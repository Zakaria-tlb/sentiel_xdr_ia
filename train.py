"""Reproducible two-corpus defensive benchmark. No network activity to analyze."""
import argparse
import gc
import hashlib
import json
import os
import shutil
from pathlib import Path
from time import perf_counter
from urllib.request import urlretrieve
import joblib
import numpy as np
import pandas as pd
import torch
import xgboost as xgb
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score,
    roc_auc_score, precision_score, recall_score, accuracy_score)
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from engine import (CLASSES,CATS,METHODS,clean,feature_matrix,to_xgb,raw_score,decisions,
                    predict,load_model,explain)

SEED=42
THR=min(6,os.cpu_count() or 1)
torch.manual_seed(SEED)
torch.set_num_threads(min(4,THR))
RAW="""srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss service
sload dload spkts dpkts swin dwin stcpb dtcpb smean dmean trans_depth response_body_len sjit djit
stime ltime sinpkt dinpkt tcprtt synack ackdat is_sm_ips_ports ct_state_ttl ct_flw_http_mthd
is_ftp_login ct_ftp_cmd ct_srv_src ct_srv_dst ct_dst_ltm ct_src_ltm ct_src_dport_ltm
ct_dst_sport_ltm ct_dst_src_ltm attack_cat label""".split()
DROP={"srcip","dstip","sport","dsport","stime","ltime","stcpb","dtcpb","attack_cat","label"}
FULL=[c for c in RAW if c not in DROP]
MAP={c.lower():c for c in CLASSES}; MAP["backdoors"]="Backdoor"
MIRROR="https://media.githubusercontent.com/media/jamshaid120/UNSW_NB15-Complete-dataset/main/"
OFF_FILES=["UNSW_NB15_training-set.csv","UNSW_NB15_testing-set.csv"]
FULL_FILES=[f"UNSW-NB15_{j}.csv" for j in range(1,5)]

def resolves(path,names,cache,download):
    roots=[path] if path else [Path("/kaggle/input"),(Path.cwd()/"data"),cache]
    for root in roots:
        for first in sorted(root.rglob(names[0])):
            p=[first.parent/n for n in names]
            if all(x.is_file() and x.stat().st_size>1_000_000 for x in p):return p
    if not download: raise FileNotFoundError("Fichiers requis : "+", ".join(names))
    cache.mkdir(parents=True,exist_ok=True)
    from concurrent.futures import ThreadPoolExecutor
    def one(n):
        p=cache/n
        z=p.with_suffix(".tmp")
        urlretrieve(MIRROR+n,z)
        if z.stat().st_size<1_000_000:raise IOError("Téléchargement incomplet : "+n)
        z.replace(p)
        return p
    with ThreadPoolExecutor(max_workers=4) as pool: return list(pool.map(one,names))

def target(df):
    b=pd.to_numeric(df["label"],errors="raise")
    if not b.isin([0,1]).all(): raise ValueError("label doit valoir 0 ou 1")
    names=df["attack_cat"].astype("string").str.strip().str.lower().map(MAP).where(b.eq(1),"Normal")
    x=pd.Categorical(names,categories=CLASSES).codes
    if (x<0).any() or (((x==0)&b.eq(1)).any()):raise ValueError("Famille d’attaque inconnue.")
    return x.copy()

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def fingerprint(x):
    return pd.util.hash_pandas_object(x,index=False).to_numpy(dtype="uint64")

def split(fp):
    z=fp ^ np.uint64(SEED)
    z=(z^(z>>30))*np.uint64(0xbf58476d1ce4e5b9)
    z=(z^(z>>27))*np.uint64(0x94d049bb133111eb)
    return ((z^(z>>31))%100).astype("uint8")

def select(df,y,m):
    return df.loc[m].reset_index(drop=True),y[m]

def official(args):
    ps=resolves(args.official_dir,OFF_FILES,args.cache/"official",args.download)
    frames={}
    for p in ps:
        df=pd.read_csv(p,low_memory=False,encoding="utf-8-sig")
        frames[len(df)]=(df,p)
    if set(frames)!={175341,82332}:
        raise ValueError("Tailles officielles attendues : 175341 train et 82332 test.")
    a,pa=frames[175341]; b,pb=frames[82332]
    fs=[c for c in a if c not in {"id","attack_cat","label","stcpb","dtcpb"}]
    ax,bx=clean(a,fs),clean(b,fs); ay,by=target(a),target(b)
    fp=fingerprint(ax); fptest=fingerprint(bx)
    shared=np.isin(fp,np.unique(fptest)); bucket=split(fp)
    # Keep the official test intact; purge only exact normalized feature overlaps
    # from official train before fitting or threshold selection (use no test labels).
    tr=(bucket<75)&~shared; early=(bucket>=75)&(bucket<85)&~shared; cal=(bucket>=85)&~shared
    common={"n_input":len(a)+len(b),"n_original_train":len(a),"n_original_test":len(b),
            "n_train_overlap_removed":int(shared.sum()),
            "n_test_rows_with_original_train_match":int(np.isin(fptest,np.unique(fp)).sum()),
            "n_test_unique_profiles":int(np.unique(fptest).size),
            "source_files":[{"effective_role":"train","name":pa.name,"rows":len(a),"sha256":sha(pa)},
                           {"effective_role":"test","name":pb.name,"rows":len(b),"sha256":sha(pb)}],
            "protocol":"Partitions officielles UNSW (175 341/82 332). Le miroir peut inverser les noms : rôle identifié par taille. Test officiel intégral, sans usage des étiquettes avant évaluation. Suppression des profils exacts communs côté entraînement seulement, puis groupes distincts pour train, arrêt anticipé et validation de seuil."}
    return fs,dict(train=select(ax,ay,tr),early=select(ax,ay,early),validation=select(ax,ay,cal),test=(bx,by)),common

def lastrow(p):
    with p.open("rb") as f:
        f.seek(-min(p.stat().st_size,16384),2)
        return f.read().rstrip(b"\r\n").splitlines()[-1].strip()

def full(args):
    ps=resolves(args.full_dir,FULL_FILES,args.cache/"full",args.download)
    parts,ys,infos=[],[],[]
    prev=None
    for p in ps:
        with p.open("rb") as f: first=f.readline().strip().removeprefix(b"\xef\xbb\xbf")
        skip=int(prev is not None and first==lastrow(prev))
        prev=p
        n=0
        for chunk in pd.read_csv(p,header=None,names=RAW,usecols=FULL+["attack_cat","label"],
            dtype=str,chunksize=160000,encoding="utf-8-sig",skiprows=skip,keep_default_na=False):
            ys.append(target(chunk)); parts.append(clean(chunk,FULL)); n+=len(chunk)
        print(p.name,n,"frontière retirée",skip,flush=True)
        infos.append({"name":p.name,"rows":n,"boundary_overlap_removed":skip,"sha256":sha(p)})
    x=pd.concat(parts,ignore_index=True); y=np.concatenate(ys)
    del parts,ys
    if len(x)!=2540044: raise ValueError(f"2 540 044 flux attendus, lu {len(x)}.")
    fp=fingerprint(x); bucket=split(fp)
    masks={"train":bucket<70,"early":(bucket>=70)&(bucket<80),
           "validation":(bucket>=80)&(bucket<90),"test":bucket>=90}
    common={"n_input":len(x),"n_test_unique_profiles":int(np.unique(fp[masks["test"]]).size),
            "source_files":infos,
            "protocol":"Quatre CSV bruts, chevauchements de frontière identiques retirés. Partition fixe 70/10/10/10 par groupes de caractéristiques identiques. Ne pas traiter comme une validation externe : même corpus de laboratoire, captures et familles communes."}
    return FULL,{k:select(x,y,m) for k,m in masks.items()},common

def fit_encoder(m, df):
    data=df.copy()
    for c in m["numeric"]:
        a=df[c].fillna(0).to_numpy(dtype=np.float32,copy=True)
        data[c]=np.sign(a)*np.log1p(np.abs(a))
    m["encoder"]=ColumnTransformer([("num",StandardScaler(),m["numeric"]),
        ("cat",OneHotEncoder(handle_unknown="ignore",min_frequency=4,dtype=np.float32),CATS)],
        sparse_threshold=1,n_jobs=1)
    return m["encoder"].fit_transform(data).astype(np.float32,copy=False)

def fit_mlp(train,y,valid,v,weights,epochs):
    # Actual PyTorch training; linear weights exported as arrays, no Torch at inference.
    torch.manual_seed(SEED)
    net=torch.nn.Sequential(torch.nn.Linear(train.shape[1],96),torch.nn.ReLU(),
                            torch.nn.Linear(96,48),torch.nn.ReLU(),torch.nn.Linear(48,10))
    loss=torch.nn.CrossEntropyLoss(weight=torch.tensor(weights,dtype=torch.float32))
    opt=torch.optim.AdamW(net.parameters(),lr=.003,weight_decay=.001)
    gen=np.random.default_rng(SEED)
    best,bw=np.inf,None
    for epoch in range(epochs):
        net.train()
        order=gen.permutation(len(y))
        for j in range(0,len(y),4096):
            idx=order[j:j+4096]
            x=torch.from_numpy(train[idx].toarray())
            yy=torch.from_numpy(y[idx].astype(np.int64))
            opt.zero_grad(set_to_none=True); L=loss(net(x),yy); L.backward(); opt.step()
        net.eval()
        cv=0.
        with torch.no_grad():
            for j in range(0,len(v),4096):
                x=torch.from_numpy(valid[j:j+4096].toarray())
                yy=torch.from_numpy(v[j:j+4096].astype(np.int64))
                cv+=float(loss(net(x),yy))*len(yy)
        cv/=len(v)
        if cv<best:
            best=cv
            bw=[(a.weight.detach().numpy().copy(),a.bias.detach().numpy().copy())
                for a in net if isinstance(a,torch.nn.Linear)]
        print(f"PyTorch MLP epoch {epoch+1}/{epochs}: loss early {cv:.5f}",flush=True)
    return bw

def cutoff(y,s):
    # Optimize binary F1 on validation only; all score ties together.
    order=np.argsort(-s,kind="stable"); p=s[order]; yy=y[order]
    j=np.r_[np.flatnonzero(p[:-1]!=p[1:]),len(p)-1]
    tp=yy.cumsum()[j]; f=2*tp/(j+1+y.sum())
    return float(p[j[int(f.argmax())]])

def capped(score, positives, negatives, fp_limit):
    order=np.argsort(-score,kind="stable"); z=score[order]
    j=np.r_[np.flatnonzero(z[:-1]!=z[1:]),len(z)-1]
    allowed=np.flatnonzero(negatives[order].cumsum()[j]<=fp_limit)
    if not len(allowed):return float(np.nextafter(z.max(),np.inf))
    hits=positives[order].cumsum()[j[allowed]]
    if hits.max(initial=0)==0:return float(np.nextafter(z.max(),np.inf))
    return float(z[j[allowed[np.argmax(hits)]]])

def train(args, dataset):
    start=perf_counter(); funcs={"official":official,"full":full}
    fs,s,meta=funcs[dataset](args)
    d=args.out/dataset; d.mkdir(parents=True,exist_ok=True)
    tr,y=s["train"]; ev,e=s["early"]; va,v=s["validation"]; te,t=s["test"]
    for k,(frame,label) in s.items():
        if len(np.unique(label))<10:raise ValueError(f"Familles absentes dans {dataset}/{k}")
    print(dataset, {k:len(f) for k,(f,_) in s.items()},flush=True)
    m={"features":fs,"numeric":[c for c in fs if c not in CATS],"categories":{
        c:sorted(tr[c].unique()) for c in CATS},"dataset":dataset,"classes":CLASSES}
    reuse=args.reuse_full_xgb if dataset=="full" else None
    begin=perf_counter()
    if reuse:
        old=json.loads((reuse/"metadonnees.json").read_text())
        assert old["features"]==fs and all(old["n_lignes"][oldk]==len(f) for oldk,(f,_) in
           zip(["train","early","calibration","test"],s.values()))
        assert old["categories"]==m["categories"]
        assert [q["sha256"] for q in old["sources"]]==[q["sha256"] for q in meta["source_files"]]
        for k,name in [("binary","detecteur_attaques.ubj"),("families","classifieur_familles.ubj")]:
            source=reuse/name
            shutil.copyfile(source,d/(k+".ubj"))
            a=xgb.XGBClassifier()
            a.load_model(source); a.set_params(device="cpu",n_jobs=THR)
            m[k]=a
        xgb_origin="Poids XGBoost de l'entraînement complet déjà exécuté, rechargés (identité des fichiers, schéma et des partitions vérifiée)."
    else:
        common=dict(tree_method="hist",device="cpu",enable_categorical=True,n_jobs=THR,random_state=SEED,
                    max_bin=128,subsample=.92,colsample_bytree=.92,reg_lambda=3,
                    n_estimators=210,early_stopping_rounds=15,learning_rate=.13)
        xt,xe=to_xgb(m,tr),to_xgb(m,ev)
        mt,me=y!=0,e!=0
        x=xgb.XGBClassifier(**common,max_depth=7,min_child_weight=4,objective="binary:logistic",eval_metric="aucpr")
        x.fit(xt,mt.astype("int8"),eval_set=[(xe,me.astype("int8"))],verbose=50)
        a=xgb.XGBClassifier(**common,max_depth=6,min_child_weight=2,objective="multi:softprob",num_class=9,eval_metric="mlogloss")
        bc=np.bincount(y[mt]-1,minlength=9); ww=np.minimum(10,(bc.max()/bc)**.45)
        wt=ww[y[mt]-1]; we=ww[e[me]-1]
        a.fit(xt.loc[mt],y[mt]-1,sample_weight=wt/wt.mean(),eval_set=[(xe.loc[me],e[me]-1)],
              sample_weight_eval_set=[we/we.mean()],verbose=50)
        m["binary"],m["families"]=x,a
        for key in ["binary","families"]:m[key].save_model(d/(key+".ubj"))
        del xt,xe
        xgb_origin="Deux XGBoost ajustés sur le train de cette expérience."
    train_times={"xgboost":None if reuse else round(perf_counter()-begin,3)}
    begin=perf_counter()
    mx=fit_encoder(m,tr); ex=feature_matrix(m,ev)
    vx=feature_matrix(m,va); tx=feature_matrix(m,te)
    ct=np.bincount(y,minlength=10); weights=np.minimum(16,(ct.max()/ct)**.32)
    w=weights[y]; w=w/w.mean()
    ml=SGDClassifier(loss="log_loss",max_iter=20 if dataset=="official" else 9,alpha=0.00003,tol=None,
                      learning_rate="optimal",average=True,random_state=SEED,n_jobs=THR)
    ml.fit(mx,y,sample_weight=w.astype(np.float32))
    m["logistic"]=ml; train_times["logistic"]=round(perf_counter()-begin,3)
    print("Régression logistique terminée",flush=True)
    begin=perf_counter()
    m["mlp_weights"]=fit_mlp(mx,y,ex,e,weights,epochs=7 if dataset=="official" else 5)
    train_times["mlp"]=round(perf_counter()-begin,3)
    begin=perf_counter()
    normal=np.flatnonzero(y==0)
    gen=np.random.default_rng(SEED); ix=gen.choice(normal,size=min(80000,len(normal)),replace=False)
    m["isolation"]=IsolationForest(n_estimators=100,max_samples=512,random_state=SEED,n_jobs=THR).fit(mx[ix])
    train_times["isolation"]=round(perf_counter()-begin,3)
    del mx,ex,ml,tr,ev
    gc.collect()
    av=v!=0
    scores={j:raw_score(m,va,j,vx,False)[0] for j in METHODS if j!="hybrid"}
    q=scores["isolation"]; sx=scores["xgboost"]
    m["isolation_reference"]=np.sort(q[~av])
    limits={j:cutoff(av,scores[j]) for j in ["logistic","xgboost","mlp"]}
    limits["isolation"]=capped(q,av,~av,int(.02*(~av).sum()))
    additional=max(1,int(.002*(~av).sum()))
    xmiss=sx < limits["xgboost"]
    limits["hybrid_isolation"]=capped(q[xmiss],av[xmiss],~av[xmiss],additional) if xmiss.any() else float(np.nextafter(q.max(),np.inf))
    m["thresholds"]=limits
    train_times["hybrid"]=0.
    to_save={k:v for k,v in m.items() if k not in {"binary","families"}}
    joblib.dump(to_save,d/"bundle.joblib",compress=3)
    print("Modèles sauvegardés ; évaluation finale",flush=True)
    reports={}
    remarks={
        "logistic":"Régression logistique OvR, perte log, optimisée par SGD.",
        "xgboost":xgb_origin, "mlp":"MLP PyTorch avec deux couches cachées ; poids exportés en NumPy.",
        "isolation":"Entraîné exclusivement sur des flux normaux. Anomalie sans famille. Seuil de validation sous plafond FPR 2 %.",
        "hybrid":"XGBoost en priorité. Isolation Forest alerte seulement sur les rejets de XGBoost. Plafond de faux positifs additionnels de 0,2 point sur la validation, pas une garantie sur test."}
    for j in METHODS:
        p,score,_,_=decisions(m,te,j,tx)
        bt=t!=0; pred=p!=0
        tn,fp,fn,tp=confusion_matrix(bt,pred,labels=[False,True]).ravel()
        sample=te.iloc[:min(1000,len(te))]
        predict(m,sample,j)
        clock=perf_counter(); predict(m,sample,j); latency=(perf_counter()-clock)*1000
        cc=list(range(11)) if j=="hybrid" else list(range(10))
        class_possible=j!="isolation"
        matrix=confusion_matrix(t,p,labels=cc).tolist() if class_possible else [[int(tn),int(fp)],[int(fn),int(tp)]]
        per=[]
        for idx,c in enumerate(CLASSES):
            mask=t==idx
            per.append({"classe":c,"support":int(mask.sum()),"recall":float((p[mask]==idx).mean()) if class_possible else None,
              "detection_recall":float((p[mask]!=0).mean()) if idx!=0 else float((p[mask]==0).mean())})
        reports[j]=dict(precision=float(precision_score(bt,pred,zero_division=0)),
          recall=float(recall_score(bt,pred)),fpr=float(fp/(fp+tn)),
          pr_auc=float(average_precision_score(bt,score)),roc_auc=float(roc_auc_score(bt,score)),
          accuracy=float(accuracy_score(bt,pred)),f1_binary=float(f1_score(bt,pred)),
          macro_f1=float(f1_score(t,p,labels=list(range(10)),average="macro",zero_division=0)) if class_possible else None,
          latency_ms_1000=latency,train_seconds=train_times[j],tp=int(tp),tn=int(tn),fp=int(fp),fn=int(fn),
          per_class=per,confusion=matrix,confusion_labels=(CLASSES+["Anomaly"] if j=="hybrid" else CLASSES) if class_possible else ["Normal","Attaque"],
          notes=remarks[j])
        print(dataset,j,{k:round(reports[j][k],5) for k in ["precision","recall","fpr","pr_auc"]},flush=True)
    h,z=reports["hybrid"],reports["xgboost"]
    report={**meta,"dataset":dataset,"n_train":len(y),"n_early":len(e),"n_validation":len(v),"n_test":len(t),
      "features":fs,"classes":CLASSES,"thresholds":limits,"methods":reports,
      "hybrid_delta":{"extra_tp":h["tp"]-z["tp"],"extra_fp":h["fp"]-z["fp"],"delta_recall":h["recall"]-z["recall"],
      "delta_fpr":h["fpr"]-z["fpr"]},"seconds":round(perf_counter()-start,3)}
    test=te.iloc[:8]
    loaded=load_model(dataset,args.out)
    for j in METHODS:
        np.testing.assert_array_equal(predict(m,test,j).prediction,predict(loaded,test,j).prediction)
    assert len(explain(loaded,test,"hybrid",top=4))==8
    (d/"benchmark.json").write_text(json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False),encoding="utf-8")
    print("OK",d,report["hybrid_delta"],flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset",choices=["official","full","both"],default="both")
    p.add_argument("--official-dir",type=Path)
    p.add_argument("--full-dir",type=Path)
    p.add_argument("--out",type=Path,default=Path("artifacts"))
    p.add_argument("--cache",type=Path,default=Path(".work"))
    p.add_argument("--download",action="store_true")
    p.add_argument("--reuse-full-xgb",type=Path,help="Optionnel : recharger les deux modèles identiques de l’expérience complète précédente après vérification.")
    a=p.parse_args()
    for name in ["official","full"] if a.dataset=="both" else [a.dataset]:
        train(a,name)
        gc.collect()

if __name__=="__main__":main()
