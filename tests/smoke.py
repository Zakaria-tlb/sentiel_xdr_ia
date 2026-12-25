"""Run after training: python tests/smoke.py [--with-full] [--official-test PATH]."""
import argparse
import itertools
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from app import app, METHODS, MAX_BYTES
import pandas as pd

p=argparse.ArgumentParser()
p.add_argument("--with-full",action="store_true")
p.add_argument("--official-test",type=Path)
args=p.parse_args()
datasets=["official","full"] if args.with_full else ["official"]
with TestClient(app,raise_server_exceptions=True) as c:
    for page in ["/","/docs","/static/index.html","/static/app.js","/static/style.css","/openapi.json","/api/health"]:
        r=c.get(page); assert r.status_code==200,(page,r.text[:120])
    inf=c.get("/api/info").json()
    for dataset in datasets:
        assert next(d for d in inf["datasets"] if d["id"]==dataset)["available"]
        rr=c.get(f"/api/benchmark/{dataset}")
        assert rr.status_code==200,rr.text
        rep=rr.json()
        assert len(rep["metrics"])==5 and len(rep["class_recall"])==50
        assert all(m["n_test"]>0 and isinstance(m["fp"],int) for m in rep["metrics"])
        template=c.get(f"/api/template/{dataset}")
        assert template.status_code==200
        for k in METHODS:
            posted=c.post(f"/api/demo?dataset={dataset}&method={k}")
            assert posted.status_code==200,(k,posted.text)
            out=posted.json()
            assert out["summary"]["n_rows"]==len(out["rows"])==32
            assert out["errors"] is None
            assert all(x["decision"] in {"normal","attack","anomaly"} for x in out["rows"])
            assert all(x["predicted_class"]=="Anomalie" for x in out["rows"] if x["decision"]=="anomaly")
            assert all(not x["explanation"] for x in out["rows"] if x["decision"]!="attack")
        r=c.post(f"/api/analyze?dataset={dataset}&method=hybrid",content=template.content)
        assert r.status_code==200,r.text
        assert r.json()["summary"]["n_rows"]==8
        assert c.post(f"/api/analyze?dataset={dataset}",content=b"x,y\n1,2").status_code==422
        assert c.post(f"/api/analyze?dataset={dataset}",content=b"x"* (MAX_BYTES+1)).status_code==413
        assert c.post(f"/api/analyze?dataset={dataset}&method=missing",content=b"").status_code==422
        print(dataset,"API, cinq méthodes, CSV, gabarit, erreurs et benchmark OK")
    if args.official_test:
        data=pd.read_csv(args.official_test,low_memory=False)
        assert len(data)==82332
        sample=data.groupby("attack_cat",dropna=False).head(25)
        x=c.post("/api/analyze?dataset=official&method=hybrid",content=sample.to_csv(index=False).encode())
        assert x.status_code==200,x.text
        h=x.json()
        assert h["errors"]["n_labeled"]==len(sample)
        assert sum(map(sum,h["errors"]["confusion"]))==len(sample)
        assert any(row["explanation"] for row in h["rows"]),"Aucune explication TreeSHAP visible"
        print(len(sample),"flux étiquetés du vrai test officiel analysés par l'API ; erreurs et TreeSHAP vérifiés.")
