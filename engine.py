"""Inference for the defensive Sentinel-XDR research benchmark."""
from pathlib import Path
import json
import numpy as np
import pandas as pd
import joblib
import xgboost as xgb
from scipy.special import softmax

CATS = ["proto","state","service"]
CLASSES = ["Normal", "Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic",
           "Reconnaissance", "Shellcode", "Worms"]
METHODS = ["logistic", "xgboost", "mlp", "isolation", "hybrid"]
OUT = Path(__file__).resolve().parent / "artifacts"

def clean(df, features):
    df = df.rename(columns={c:str(c).strip().lower() for c in df.columns})
    if df.columns.duplicated().any():
        raise ValueError("Colonnes dupliquées après normalisation des noms.")
    missing = [c for c in features if c not in df]
    if missing:
        raise ValueError("Colonnes manquantes : " + ", ".join(missing))
    df = df[features].copy()
    for c in features:
        if c in CATS:
            df[c] = df[c].astype("string").fillna("").str.strip().str.lower().replace("", "__manquant__").astype(object)
        else:
            s = df[c]
            if not pd.api.types.is_numeric_dtype(s.dtype):
                s = pd.to_numeric(s.astype("string").str.strip(), errors="coerce")
            s = s.astype("float32").replace([np.inf,-np.inf],np.nan)
            df[c] = s.mask(s == 0, 0.)
    return df

def load_model(dataset, path=None):
    if dataset not in ["official","full"]:
        raise ValueError("Corpus inconnu.")
    d = (Path(path) if path is not None else OUT) / dataset
    o = joblib.load(d/"bundle.joblib")
    for name in ["binary","families"]:
        m = xgb.XGBClassifier()
        m.load_model(d/(name+".ubj"))
        m.set_params(device="cpu", n_jobs=4)
        o[name] = m
    if (d/"precision_profile.json").exists():
        o["thresholds_soc"] = json.loads((d/"precision_profile.json").read_text(encoding="utf-8"))["thresholds_soc"]
    return o

def to_xgb(model, df):
    d = df.copy()
    for c, categories in model["categories"].items():
        d[c] = pd.Categorical(d[c], categories=categories)
    return d

def feature_matrix(model, df):
    df = df.copy()
    for c in model["numeric"]:
        a = df[c].fillna(0).to_numpy(dtype="float32",copy=True)
        df[c] = np.sign(a)*np.log1p(np.abs(a))
    return model["encoder"].transform(df).astype(np.float32,copy=False)

def mlp_logits(weights, mx):
    logits=[]
    for j in range(0,mx.shape[0],4096):
        x=mx[j:j+4096]
        x=x.toarray() if hasattr(x,"toarray") else x
        for k,(w,b) in enumerate(weights):
            x=x@w.T+b
            if k<len(weights)-1: np.maximum(x,0,out=x)
        logits.append(x)
    return np.concatenate(logits,axis=0)

def raw_score(model, df, method, mx=None, with_family=True):
    if method in ["xgboost","hybrid"]:
        x = to_xgb(model,df)
        s = model["binary"].predict_proba(x)[:,1].astype("float64")
        q = model["families"].predict(x).astype("int16")+1 if with_family else None
        return s,q
    if mx is None: mx=feature_matrix(model,df)
    if method == "isolation":
        return -model["isolation"].score_samples(mx), None
    prob = model["logistic"].predict_proba(mx) if method=="logistic" else softmax(
        mlp_logits(model["mlp_weights"], mx),axis=1)
    return (1-prob[:,0]).astype("float64"), (np.argmax(prob[:,1:],axis=1)+1).astype("int16")

def anomaly_percentile(model, score):
    ref=np.asarray(model["isolation_reference"])
    return np.searchsorted(ref,score,side="left") / len(ref)

def decisions(model, df, method, mx=None, profile="benchmark"):
    if profile not in {"benchmark","soc"}: raise ValueError("Profil inconnu.")
    limits = model["thresholds"]
    if profile == "soc":
        if method not in {"xgboost","hybrid"}: raise ValueError("Profil SOC disponible pour XGBoost et l’hybride.")
        if "thresholds_soc" not in model: raise ValueError("Profil SOC indisponible pour ce corpus.")
        limits = {**limits, **model["thresholds_soc"]}
    if method=="isolation":
        iso,_ = raw_score(model,df,"isolation",mx)
        alerts = iso>=limits["isolation"]
        return np.where(alerts,10,0), anomaly_percentile(model,iso), np.full(len(df),np.nan),anomaly_percentile(model,iso)
    s,q = raw_score(model,df,method,mx)
    t=limits["xgboost" if method=="hybrid" else method]
    code=np.where(s>=t,q,0)
    if method!="hybrid":
        return code,s,s,np.full(len(df),np.nan)
    iso,_=raw_score(model,df,"isolation",mx)
    selected=(code==0) & (iso>=limits["hybrid_isolation"])
    code[selected]=10
    if np.isfinite(limits["hybrid_isolation"]) and limits["hybrid_isolation"] <= 1.:
        # If the XGB gate fires, put the row ahead of all normal rows; otherwise IF
        # is a secondary score. Both each threshold in ratio space occurs at 1.
        ranking=np.maximum(s/max(t,1e-12),iso/max(limits["hybrid_isolation"],1e-12))
    else: ranking=s/max(t,1e-12)
    # Monotone, bounded ranking; 0.5 is the fusion cut, not a probability.
    return code,ranking/(1+ranking),s,anomaly_percentile(model,iso)

def predict(model, df, method="hybrid", profile="benchmark"):
    if method not in METHODS: raise ValueError("Méthode inconnue.")
    if len(df)==0: raise ValueError("Aucun flux exploitable.")
    d=clean(df,model["features"])
    p,score,s,a=decisions(model,d,method,profile=profile)
    desc=np.where(p==10,"Score Isolation Forest au-dessus du seuil ; famille non attribuée.",
                   np.where(p!=0,"Score supervisé au-dessus du seuil de décision pour ce corpus.",
                            "Aucun seuil de décision franchi."))
    return pd.DataFrame({"prediction":np.asarray(CLASSES+["Anomaly"])[p],
           "decision":np.where(p==10,"anomaly",np.where(p==0,"normal","attack")),
           "alert":p!=0,"score":score,"supervised_score":s,"anomaly_score":a,
           "explanation":desc},index=df.index)

def explain(model,df,method="hybrid",top=4):
    """Binary TreeSHAP on XGBoost raw log odds; never presented as an IF explanation."""
    if method not in {"hybrid","xgboost"} or len(df)==0: return [[] for _ in range(len(df))]
    d=clean(df,model["features"])
    x=to_xgb(model,d)
    a=model["binary"]
    b=a.get_booster()
    n=getattr(a,"best_iteration",b.num_boosted_rounds()-1)+1
    z=b.predict(xgb.DMatrix(x,enable_categorical=True),pred_contribs=True,iteration_range=(0,n))[:,:-1]
    cols=model["features"]
    rows=[]
    for i,v in enumerate(z):
        rec=[]
        for k in np.argsort(-np.abs(v))[:min(top,len(cols))]:
            value=d.iloc[i,k]
            if pd.isna(value): value=None
            if isinstance(value,np.generic): value=value.item()
            rec.append({"feature":cols[k],"value":value,"contribution":float(v[k])})
        rows.append(rec)
    return rows
