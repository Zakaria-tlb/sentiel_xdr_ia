"""Separate SOC operating point, evaluated on the same held-out tests."""
import argparse
import json
from pathlib import Path
from time import perf_counter,sleep
import numpy as np
from engine import load_model,raw_score,decisions,CLASSES,predict
from train import official,full,capped
from sklearn.metrics import (confusion_matrix,f1_score,average_precision_score,roc_auc_score,
    accuracy_score,precision_score,recall_score)

def results(y,p,s,time,note):
    t=y!=0; alerted=p!=0
    tn,fp,fn,tp=confusion_matrix(t,alerted,labels=[False,True]).ravel()
    labs=CLASSES+["Anomaly"]
    per=[]
    for i,c in enumerate(CLASSES):
        mask=y==i
        per.append(dict(classe=c,support=int(mask.sum()),recall=float((p[mask]==i).mean()),
             detection_recall=float((p[mask]!=0).mean()) if i else float((p[mask]==0).mean())))
    return dict(precision=float(precision_score(t,alerted,zero_division=0)),
      recall=float(recall_score(t,alerted)),fpr=float(fp/(fp+tn)),
      accuracy=float(accuracy_score(t,alerted)),f1_binary=float(f1_score(t,alerted,zero_division=0)),
      pr_auc=float(average_precision_score(t,s)),roc_auc=float(roc_auc_score(t,s)),
      macro_f1=float(f1_score(y,p,labels=range(10),average="macro",zero_division=0)),
      tn=int(tn),fp=int(fp),fn=int(fn),tp=int(tp),latency_ms_1000=time,train_seconds=None,
      per_class=per,confusion=confusion_matrix(y,p,labels=range(len(labs))).tolist(),confusion_labels=labs,
      notes=note)

def store(p,record):
    z=p.with_suffix(".tmp");z.write_text(json.dumps(record,ensure_ascii=False,indent=2,allow_nan=False),encoding="utf-8");z.replace(p)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset",choices=["official","full"],default="official")
    p.add_argument("--official-dir",type=Path)
    p.add_argument("--full-dir",type=Path)
    p.add_argument("--cache",type=Path,default=Path(".work"))
    p.add_argument("--out",type=Path,default=Path("artifacts"))
    p.add_argument("--download",action="store_true")
    a=p.parse_args()
    _,splits,_=(official if a.dataset=="official" else full)(a)
    xv,yv=splits.pop("validation")
    xt,yt=splits.pop("test")
    del splits
    dest=a.out/a.dataset
    t0=perf_counter()
    while not (dest/"benchmark.json").exists():
        if perf_counter()-t0>750: raise TimeoutError("Benchmark principal absent.")
        sleep(3)
    m=load_model(a.dataset,a.out)
    by=yv!=0
    score,_=raw_score(m,xv,"xgboost",with_family=False)
    a_score,_=raw_score(m,xv,"isolation",with_family=False)
    tx=capped(score,by,~by,int(.02*(~by).sum()))
    rejected=score<tx
    ti=(capped(a_score[rejected],by[rejected],~by[rejected],int(.005*(~by).sum()))
        if rejected.any() else 1.01)
    if not (rejected & by & (a_score>=ti)).any():
        ti=1.01
    limits={"xgboost":tx,"hybrid_isolation":ti}
    m["thresholds_soc"]=limits
    note="Seuils fixés uniquement sur validation : rappel maximal sous FPR XGBoost ≤ 2 %, puis récupération Isolation Forest sous +0,5 point FPR. Même test isolé que le benchmark principal, pas un nouveau test indépendant."
    rv,rt={},{}
    for method in ["xgboost","hybrid"]:
        for (df,y,d) in [(xv,yv,rv),(xt,yt,rt)]:
            pred,ss,_,_=decisions(m,df,method,profile="soc")
            sm=df.iloc[:1000]
            predict(m,sm,method,profile="soc")
            tick=perf_counter(); predict(m,sm,method,profile="soc"); latency=(perf_counter()-tick)*1000
            d[method]=results(y,pred,ss,latency,note)
    def delta(q):
        h,z=q["hybrid"],q["xgboost"]
        return dict(extra_tp=h["tp"]-z["tp"],extra_fp=h["fp"]-z["fp"],delta_recall=h["recall"]-z["recall"],delta_fpr=h["fpr"]-z["fpr"])
    result=dict(dataset=a.dataset,profile="soc",thresholds_soc=limits,protocol=note,
       validations=rv, methods=rt,hybrid_delta=delta(rt), validation_delta=delta(rv))
    store(dest/"precision_profile.json",result)
    b=json.loads((dest/"benchmark.json").read_text())
    b["thresholds_soc"]=limits
    b["profiles"]={"soc":result}
    store(dest/"benchmark.json",b)
    re=load_model(a.dataset,a.out)
    for method in ["xgboost","hybrid"]:
        np.testing.assert_array_equal(predict(re,xt.iloc[:10],method,profile="soc").prediction,
           predict(m,xt.iloc[:10],method,profile="soc").prediction)
        print(a.dataset,method,{k:rt[method][k] for k in ["precision","recall","fpr","macro_f1","tp","fp"]},flush=True)
    print(a.dataset,limits,result["hybrid_delta"],flush=True)
if __name__=="__main__":main()
