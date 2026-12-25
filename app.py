"""Private, local-only-by-default web interface for the defensive Sentinel-XDR IDS."""
from __future__ import annotations

import csv
import io
import json
import math
import os
from functools import lru_cache
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sklearn.metrics import confusion_matrix
from starlette.concurrency import run_in_threadpool

ROOT = Path(__file__).resolve().parent
ARTIFACTS = Path(os.environ.get("SENTINEL_ARTIFACTS", ROOT / "artifacts"))
MAX_ROWS = 30_000
MAX_BYTES = 5 * 1024 * 1024
METHODS = {"logistic":"Régression logistique", "xgboost":"XGBoost",
           "isolation":"Isolation Forest", "mlp":"MLP (PyTorch)", "hybrid":"Hybride XGBoost + Isolation Forest"}
DATASETS = {"official":"UNSW‑NB15 • partitions officielles", "full":"UNSW‑NB15 • corpus complet"}
RAW = """srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss service
sload dload spkts dpkts swin dwin stcpb dtcpb smean dmean trans_depth response_body_len sjit djit
stime ltime sinpkt dinpkt tcprtt synack ackdat is_sm_ips_ports ct_state_ttl ct_flw_http_mthd
is_ftp_login ct_ftp_cmd ct_srv_src ct_srv_dst ct_dst_ltm ct_src_ltm ct_src_dport_ltm
ct_dst_sport_ltm ct_dst_src_ltm attack_cat label""".split()
ALIASES = {"smeansz":"smean","dmeansz":"dmean","res_bdy_len":"response_body_len",
           "sintpkt":"sinpkt","dintpkt":"dinpkt","ct_src_ ltm":"ct_src_ltm",
           "attackcat":"attack_cat","family":"attack_cat","famille":"attack_cat"}
TRUTH = {"normal":"Normal","benign":"Normal","0":"Normal","0.0":"Normal","1":"Attaque","1.0":"Attaque",
         "backdoor":"Backdoor","backdoors":"Backdoor","dos":"DoS","analysis":"Analysis","exploits":"Exploits",
         "fuzzers":"Fuzzers","generic":"Generic","reconnaissance":"Reconnaissance","shellcode":"Shellcode",
         "worms":"Worms","attaque":"Attaque"}
FAMILIES = ["Normal","Analysis","Backdoor","DoS","Exploits","Fuzzers","Generic","Reconnaissance","Shellcode","Worms"]
app = FastAPI(title="Sentinel-XDR AI", version="2.0", description="Détection défensive sur caractéristiques de flux UNSW-NB15.")
app.mount("/static", StaticFiles(directory=ROOT / "static", check_dir=False), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path == "/" or request.url.path.startswith(("/api", "/static/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(ROOT / "static" / "index.html")


def check(dataset: str, method: str | None = None, profile: str = "benchmark"):
    if dataset not in DATASETS:
        raise HTTPException(404, "Corpus inconnu.")
    if method is not None and method not in METHODS:
        raise HTTPException(422, "Méthode inconnue.")
    if profile not in {"benchmark","soc"} or profile=="soc" and method not in {"xgboost","hybrid"}:
        raise HTTPException(422, "Profil invalide pour cette méthode.")


@lru_cache(maxsize=2)
def get_model(dataset):
    import engine
    return engine.load_model(dataset, ARTIFACTS)


def model_or_503(dataset):
    try:
        return get_model(dataset)
    except FileNotFoundError:
        raise HTTPException(503, "Modèles absents. Décompresse le bundle complet ou exécute train.py.") from None


def features(model):
    cols = model.get("features")
    if cols is None:
        cols = model["schema"]["features"]
    return [str(c) for c in cols]


def categorical(model):
    cols = model.get("categorical", model.get("cat_features", ["proto","state","service"]))
    return list(cols) if cols is not None else ["proto","state","service"]


@app.get("/api/info")
def info():
    available = []
    for k, label in DATASETS.items():
        try:
            m = get_model(k)
        except FileNotFoundError:
            available.append({"id": k, "label": label, "features": [], "methods": [], "available": False})
        else:
            available.append({"id": k, "label": label, "features": features(m),
                              "methods": list(METHODS), "available": True, "profiles": ["benchmark","soc"] if (ARTIFACTS/k/"precision_profile.json").is_file() else ["benchmark"]})
    return {"datasets":available, "methods":[{"id":k,"label":v} for k,v in METHODS.items()],
            "max_rows":MAX_ROWS, "max_bytes":MAX_BYTES}


@app.get("/api/health")
def health():
    return {"status":"ok", "build":"sentiel-xdr-ia-v4", "models":{k:(ARTIFACTS/k/"benchmark.json").is_file() for k in DATASETS}}


@app.get("/api/benchmark/{dataset}")
def benchmark(dataset: str):
    check(dataset)
    p = ARTIFACTS / dataset / "benchmark.json"
    if not p.is_file():
        raise HTTPException(503,"Rapport de benchmark indisponible.")
    value = json.loads(p.read_text(encoding="utf-8"))
    return JSONResponse(json_clean(normalize_benchmark(dataset,value)))


def json_clean(x):
    if isinstance(x, dict):
        return {str(k):json_clean(v) for k,v in x.items()}
    if isinstance(x, (list,tuple,np.ndarray)):
        return [json_clean(v) for v in x]
    if x is None or x is pd.NA:
        return None
    if isinstance(x, (np.bool_,)):
        return bool(x)
    if isinstance(x, (np.integer,)):
        return int(x)
    if isinstance(x, (float,np.floating)):
        return float(x) if math.isfinite(float(x)) else None
    return x


def normalize_benchmark(dataset, raw):
    value = dict(raw)
    value.setdefault("dataset",dataset)
    value.setdefault("note",raw.get("protocol") or (
        "Partitions officielles ; seuils fixés sans utiliser le test." if dataset=="official" else
        "Corpus complet ; test interne au corpus. Non comparable directement au split officiel."))
    value.setdefault("counts", {k:raw.get(k) for k in ("n_input","n_train","n_early","n_validation","n_test","n_train_overlap_removed")
                                if raw.get(k) is not None})
    methods = raw.get("methods",{})
    rows, by_class = [], []
    if isinstance(methods,dict):
        for key in ("logistic","xgboost","isolation","mlp","hybrid"):
            r=methods.get(key)
            if not r: continue
            rows.append({**r,"method":key,"latency_ms":r.get("latency_ms_1000"),"n_test":raw.get("n_test")})
            fam = r.get("per_class",[])
            iterator = ([{"family": name, **v} for name,v in fam.items() if isinstance(v,dict)]
                        if isinstance(fam,dict) else fam)
            for row in iterator:
                by_class.append({"method":key, **row,
                                 "family":row.get("family",row.get("class",row.get("classe")))})
    value.setdefault("metrics",rows)
    value.setdefault("class_recall",by_class)
    value.setdefault("hybrid_delta",{})
    extra = raw.get("profiles",{}).get("soc")
    if isinstance(extra,dict):
        sr = extra.get("methods",extra)
        additional_rows, recalls = [], []
        for key in ("xgboost","hybrid"):
            q=sr.get(key)
            if not isinstance(q,dict): continue
            additional_rows.append({**q,"method":key,"latency_ms":q.get("latency_ms_1000"),"n_test":raw.get("n_test")})
            for f in q.get("per_class",[]):
                recalls.append({**f,"method":key,"family":f.get("family",f.get("classe"))})
        value["soc"]={"metrics":additional_rows,"class_recall":recalls,"hybrid_delta":extra.get("hybrid_delta",{}),
                      "note":extra.get("note",extra.get("protocol","Profil SOC : plafonds FPR sur la validation uniquement ; évaluation sur le même test."))}
    return value


def normalize_header(col):
    name = str(col).strip().lower().replace("\ufeff","")
    return ALIASES.get(name,name)


def parse_csv(payload, dataset, expected, category_columns):
    try:
        txt = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(422, "Enregistre le CSV en UTF‑8.") from None
    if "\x00" in txt:
        raise HTTPException(422, "Le fichier contient des octets non valides pour un CSV.")
    peek = txt.partition("\n")[0]
    delimiter = ";" if peek.count(";") > peek.count(",") else ","
    try:
        reader = csv.reader(io.StringIO(txt,newline=""),delimiter=delimiter,strict=True)
        first = next((row for row in reader if row and any(str(v).strip() for v in row)),None)
        if not first:
            raise HTTPException(422,"Le CSV est vide.")
        headers = [normalize_header(v) for v in first]
        has_label = "label" in headers or "attack_cat" in headers
        expected_normalized = [normalize_header(c) for c in expected]
        standard_columns = set(expected_normalized).intersection(headers)
        if dataset=="full" and not has_label and len(first)==49 and len(standard_columns)<4 and "." in first[0]:
            import itertools
            reader = itertools.chain([first],reader)
            headers = RAW.copy()
        if not all(headers) or len(set(headers)) != len(headers):
            raise HTTPException(422,"Vérifie les en-têtes vides ou les colonnes dupliquées.")
        missing = [orig for orig,key in zip(expected,expected_normalized) if key not in headers]
        if missing:
            raise HTTPException(422,"Colonnes manquantes : "+", ".join(missing))
        data = []
        for row in reader:
            if not row or not any(str(v).strip() for v in row):
                continue
            if len(row)!=len(headers):
                raise HTTPException(422,f"Ligne {len(data)+2} : {len(row)} colonnes au lieu de {len(headers)}.")
            if len(data)>=MAX_ROWS:
                raise HTTPException(413,f"Limite : {MAX_ROWS:,} flux par analyse.")
            if any(len(v)>2048 for v in row):
                raise HTTPException(422,"Une cellule dépasse la taille maximale autorisée.")
            data.append(row)
    except csv.Error:
        raise HTTPException(422,"CSV mal formé : vérifie les guillemets et les séparateurs.") from None
    if not data:
        raise HTTPException(422,"Aucun flux après l'en-tête.")
    table = pd.DataFrame(data,columns=headers)
    cat = {normalize_header(c) for c in category_columns}
    for c in expected_normalized:
        values = table[c].astype(str).str.strip()
        if c in cat:
            table[c] = values
            continue
        if delimiter==";":
            values = values.str.replace(",",".",regex=False)
        numeric = pd.to_numeric(values,errors="coerce")
        blank = values.str.lower().isin(["","-","nan","na","none","null","?","inf","-inf","+inf"])
        invalid = numeric.isna() & ~blank
        if invalid.any():
            line = int(np.flatnonzero(invalid)[0])+2
            raise HTTPException(422,f"Valeur numérique invalide en colonne {c}, ligne {line}.")
        table[c] = numeric.replace([np.inf,-np.inf],np.nan)
    x = table[expected_normalized].copy()
    x.columns = expected
    return x, row_truth(table)


def row_truth(table):
    families = table.get("attack_cat")
    binary = table.get("label")
    if families is None and binary is None:
        return [None]*len(table)
    f = families.astype(str).tolist() if families is not None else [""]*len(table)
    y = binary.astype(str).tolist() if binary is not None else [""]*len(table)
    truth = []
    for fam, label in zip(f,y):
        f0 = str(fam).strip().lower()
        l0 = str(label).strip().lower()
        a = TRUTH.get(f0)
        b = TRUTH.get(l0)
        # An empty family without a binary ground truth is unknown, not Normal.
        truth.append(a or b)
    return truth


def decision(item):
    d = str(item.get("decision","")).lower()
    if d in {"normal","attack","anomaly"}: return d
    cl = str(item.get("prediction","")).strip().lower()
    if cl in {"anomaly","anomalie","anomaly_review","anomalie à vérifier","anomalie à examiner"} or "anomal" in cl: return "anomaly"
    return "attack" if bool(item.get("alert",cl not in {"normal","benign",""})) else "normal"


def error_report(rows):
    known = [r for r in rows if r["truth"] is not None]
    if not known:
        return None
    binary_only = any(r["truth"]=="Attaque" for r in known) or all(r["predicted_class"] in {"Normal","Attaque","Anomalie"} for r in known)
    if binary_only:
        labels = ["Normal","Attaque"]
        obs = ["Normal" if r["truth"]=="Normal" else "Attaque" for r in known]
        pred = ["Normal" if r["decision"]=="normal" else "Attaque" for r in known]
    else:
        labels = FAMILIES.copy()
        obs = [r["truth"] for r in known]
        pred = [r["predicted_class"] for r in known]
        for c in sorted(set(obs+pred)-set(labels)):
            labels.append(c)
    # Compter les alertes binaires séparément des erreurs de famille.
    false_positives = sum(r["truth"] == "Normal" and r["decision"] != "normal" for r in known)
    false_negatives = sum(r["truth"] != "Normal" and r["decision"] == "normal" for r in known)
    normal_count = sum(r["truth"] == "Normal" for r in known)
    cm = confusion_matrix(obs,pred,labels=labels)
    accuracy = sum(x==y for x,y in zip(obs,pred))/len(obs)
    return {"accuracy":accuracy,"labels":labels,"confusion":cm.tolist(),"n_errors":sum(x!=y for x,y in zip(obs,pred)),
            "scope":"binaire" if binary_only else "multiclasse ; une anomalie n’est pas une famille",
            "n_labeled":len(known), "fp":false_positives, "fn":false_negatives,
            "n_normal":normal_count, "fpr":false_positives/normal_count if normal_count else None,
            "per_class":[{"family":k,"support":int(cm[i].sum()),
                "recall":float(cm[i,i]/cm[i].sum()) if cm[i].sum() else None} for i,k in enumerate(labels) if cm[i].sum()]}


def explore(x):
    categories = {}
    numeric = []
    for name in ("proto","service","state"):
        if name in x:
            values=x[name].astype("string").fillna("").str.strip().str.lower().str.slice(0,56)
            c=values.replace("","(manquant)").value_counts().head(8)
            categories[name]=[{"value":str(v),"count":int(n)} for v,n in c.items()]
    for name in ("dur","sbytes","dbytes","spkts","dpkts"):
        if name in x:
            v=pd.to_numeric(x[name],errors="coerce").replace([np.inf,-np.inf],np.nan).dropna()
            numeric.append({"feature":name,"n":len(v),"median":float(v.median()) if len(v) else None,
                            "p95":float(v.quantile(.95)) if len(v) else None})
    missing=0
    for name in x:
        v=x[name]
        missing+=int((v.isna() | v.astype(str).str.strip().eq("")).sum())
    return {"categories":categories,"numeric":numeric,"missing_values":missing}


def analyze_frame(dataset,method,source,model,x,truth,profile="benchmark"):
    import engine
    started = perf_counter()
    pred = engine.predict(model,x,method,profile=profile) if profile!="benchmark" else engine.predict(model,x,method)
    duration = (perf_counter()-started)*1000
    records = pred.to_dict("records")
    contributions_map = {}
    if method in {"xgboost","hybrid"} and hasattr(engine,"explain"):
        candidate = [i for i,item in enumerate(records) if decision(item)=="attack"][:120]
        if candidate:
            details = engine.explain(model,x.iloc[candidate],method=method,top=4)
            contributions_map = dict(zip(candidate,details))
    rows=[]
    for i,item in enumerate(records):
        state=decision(item)
        cls=item.get("prediction",item.get("predicted_class"))
        classification = "Normal" if state=="normal" else "Anomalie" if state=="anomaly" else (str(cls) if cls else "Attaque")
        ex=item.get("explanation",item.get("contributions"))
        contributions = contributions_map.get(i,ex if isinstance(ex,list) else [])
        reason = item.get("reason") or (ex if isinstance(ex,str) else None)
        if not reason:
            reason={"normal":"Aucun seuil d’alerte franchi.","anomaly":"Isolation Forest signale un écart au profil appris ; la famille reste indéterminée.",
                    "attack":"Le modèle supervisé signale une attaque."}[state]
        rows.append({"id":i+1,"decision":state,"predicted_class":classification,
                     "attack_score":item.get("supervised_score",item.get("attack_score")),
                     "anomaly_score":item.get("anomaly_score"),"score":item.get("score"),
                     "truth":truth[i],"explanation":contributions,"reason":reason,
                     "explanation_type":"TreeSHAP XGBoost binaire • marge brute" if contributions else None})
    summary={"n_rows":len(rows),"n_attacks":sum(r["decision"]=="attack" for r in rows),
             "n_anomalies":sum(r["decision"]=="anomaly" for r in rows),
             "n_alerts":sum(r["decision"]!="normal" for r in rows),"latency_ms":duration}
    return JSONResponse(json_clean({"dataset":dataset,"method":method,"profile":profile,"source":source,"summary":summary,
                                    "rows":rows,"errors":error_report(rows),"exploration":explore(x),"explanation_note":"TreeSHAP sur les 120 premières alertes classifiées au maximum. Les alertes Isolation Forest ne sont pas des classes d’attaque."}))


@app.post("/api/analyze")
async def analyze(request:Request,dataset:str="official",method:str="hybrid",profile:str="benchmark"):
    check(dataset,method,profile)
    body=bytearray()
    async for chunk in request.stream():
        if len(chunk)+len(body)>MAX_BYTES:
            raise HTTPException(413,"Fichier trop volumineux (5 Mio max).")
        body.extend(chunk)
    model=await run_in_threadpool(model_or_503,dataset)
    x,truth=await run_in_threadpool(parse_csv,body,dataset,features(model),categorical(model))
    return await run_in_threadpool(analyze_frame,dataset,method,"CSV importé",model,x,truth,profile)


def demo_frame(model):
    cols=features(model)
    rng=np.random.default_rng(42)
    # Synthetic feature values: these are demonstrations, not ground truth or external tests.
    items=[]
    for i in range(32):
        sample=dict.fromkeys(cols,0)
        sample.update({"proto":"udp" if i%3==0 else "tcp","state":"con" if i%3==0 else "fin",
                       "service":"dns" if i%3==0 else "http" if i%2==0 else "-",
                       "dur":float(rng.uniform(.0003,.09)),"sbytes":int(rng.integers(120,1900)),
                       "dbytes":int(rng.integers(80,3800)),"spkts":int(rng.integers(2,11)),
                       "dpkts":int(rng.integers(2,12)),"sttl":31,"dttl":29,"smean":72,"dmean":86,
                       "ct_srv_src":4,"ct_srv_dst":5,"ct_dst_ltm":2,"ct_src_ltm":3,"ct_state_ttl":0,
                       "swin":0 if i%3==0 else 255,"dwin":0 if i%3==0 else 255})
        sample["sload"]=8*sample["sbytes"]/max(sample["dur"],.001)
        sample["dload"]=8*sample["dbytes"]/max(sample["dur"],.001)
        if i%8 in (6,7):
            odd=dict(proto="udp",state="int",service="-",dbytes=0,dpkts=0,sttl=254,dttl=0,
                     ct_state_ttl=2,ct_srv_dst=42,ct_srv_src=37,ct_dst_ltm=29)
            if i%8==7:
                odd.update(sttl=60,ct_srv_src=21,sbytes=59001,dur=.002)
            sample.update(odd)
        items.append({c:sample.get(normalize_header(c),sample.get(c,0)) for c in cols})
    return pd.DataFrame(items,columns=cols)


@app.post("/api/demo")
def demo(dataset:str="official",method:str="hybrid",profile:str="benchmark"):
    check(dataset,method,profile)
    model=model_or_503(dataset)
    x=demo_frame(model)
    return analyze_frame(dataset,method,"Démonstration synthétique • sans vérité terrain",model,x,[None]*len(x),profile)


@app.get("/api/template/{dataset}")
def template(dataset:str):
    check(dataset)
    model=model_or_503(dataset)
    text=demo_frame(model).iloc[:8].to_csv(index=False)
    return Response(text,media_type="text/csv",headers={"Content-Disposition":f"attachment; filename=sentinel_modele_{dataset}.csv"})
