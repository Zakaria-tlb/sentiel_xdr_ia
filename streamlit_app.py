"""Optional Streamlit dashboard using exactly the same engine as FastAPI."""
import json
import pandas as pd
import streamlit as st
from fastapi import HTTPException
from app import (ARTIFACTS, DATASETS, METHODS, MAX_ROWS, MAX_BYTES, get_model, features,
                 categorical, demo_frame, analyze_frame, normalize_benchmark, parse_csv)

st.set_page_config(page_title="Sentinel-XDR AI", page_icon="🛡️", layout="wide")
st.title("🛡️ Sentinel-XDR AI")
st.caption("Supervision de flux réseau · XGBoost + Isolation Forest · expérimentation UNSW-NB15")
dataset="official"
method=st.sidebar.selectbox("Méthode",list(METHODS),index=4,format_func=METHODS.get)
profile = ("soc" if method in {"xgboost","hybrid"} and (ARTIFACTS/dataset/"precision_profile.json").is_file() else "benchmark")
tab1,tab2,tab3 = st.tabs(["Analyser les flux","Comparer les modèles","Protocole et limites"])

with tab1:
    st.caption(f"CSV UTF-8, {MAX_ROWS:,} flux et 5 Mio maximum. Aucune mise en quarantaine automatique.")
    try:
        mdl=get_model(dataset)
    except FileNotFoundError:
        st.error("Les modèles de ce corpus sont absents.")
        mdl=None
    if mdl is not None:
        st.download_button("Télécharger un exemple de format CSV",demo_frame(mdl).iloc[:8].to_csv(index=False),
                           f"format_{dataset}.csv", "text/csv")
        upload=st.file_uploader("Importer des caractéristiques de flux",type="csv")
        c1,c2=st.columns(2)
        analyze=c1.button("Analyser le fichier",disabled=upload is None,type="primary",use_container_width=True)
        demo=c2.button("Charger la démo synthétique",use_container_width=True)
        if analyze or demo:
            try:
                if demo:
                    x=demo_frame(mdl)
                    truth=[None]*len(x)
                    source="Démonstration synthétique, sans vérité terrain"
                else:
                    raw=upload.getvalue()
                    if len(raw)>MAX_BYTES: raise HTTPException(413,"Le fichier dépasse 5 Mio.")
                    x,truth=parse_csv(raw,dataset,features(mdl),categorical(mdl))
                    source="CSV importé"
                st.session_state["last"] = json.loads(analyze_frame(dataset,method,source,mdl,x,truth,profile).body)
            except (HTTPException,ValueError) as exc:
                st.error(str(getattr(exc,"detail",exc)))
        p=st.session_state.get("last")
        if p and p["dataset"]==dataset and p["method"]==method and p.get("profile")==profile:
            st.caption(p["source"])
            with st.expander("Explorer les caractéristiques du fichier"):
                for k,v in p.get("exploration",{}).get("categories",{}).items():
                    st.write(k)
                    st.dataframe(v,hide_index=True)
                st.dataframe(p.get("exploration",{}).get("numeric",[]),hide_index=True)
            s=p["summary"]
            for col,label,key in zip(st.columns(4),["Flux","Attaques classifiées","Anomalies","Latence d'inférence"],
                                    ["n_rows","n_attacks","n_anomalies","latency_ms"]):
                col.metric(label,f"{s[key]:.1f} ms" if key=="latency_ms" else s[key])
            e=p.get("errors")
            st.metric("Faux positifs (flux étiquetés)", e["fp"] if e else "Non mesurable")
            mode=st.selectbox("Filtrer",["Tous","Alertes","Attaques","Anomalies","Normaux"])
            m={"Attaques":"attack","Anomalies":"anomaly","Normaux":"normal"}
            z=[r for r in p["rows"] if mode=="Tous" or mode=="Alertes" and r["decision"]!="normal" or m.get(mode)==r["decision"]]
            df=pd.DataFrame(z).drop(columns=["explanation","explanation_type"],errors="ignore")
            st.dataframe(df,hide_index=True,use_container_width=True)
            st.download_button("Exporter les résultats filtrés",df.to_csv(index=False),f"sentinel_{dataset}_{method}.csv","text/csv")
            if z:
                selected=st.selectbox("Flux à expliquer",[r["id"] for r in z])
                row=next(r for r in z if r["id"]==selected)
                st.write(row["reason"])
                if row["explanation"]:
                    st.caption(row["explanation_type"])
                    st.dataframe(row["explanation"],hide_index=True)
            if p["errors"]:
                e=p["errors"]
                st.subheader("Erreurs sur le fichier étiqueté")
                st.caption(e["scope"])
                st.write(f"{e['n_errors']} erreurs sur {e['n_labeled']} flux étiquetés.")
                st.dataframe(pd.DataFrame(e["confusion"],index=e["labels"],columns=e["labels"]))
                st.dataframe(e["per_class"],hide_index=True)

with tab2:
    bench_dataset=st.selectbox("Corpus évalué", list(DATASETS),format_func=DATASETS.get)
    reportfile=ARTIFACTS/bench_dataset/"benchmark.json"
    if not reportfile.is_file():
        st.warning("Rapport absent.")
    else:
        r=normalize_benchmark(bench_dataset,json.loads(reportfile.read_text(encoding="utf-8")))
        st.subheader(DATASETS[bench_dataset])
        if r.get("soc",{}).get("metrics"):
            if st.radio("Profil mesuré",["Comparatif des cinq méthodes","SOC : XGBoost et hybride"],horizontal=True).startswith("SOC"):
                r={**r,**r["soc"]}
        wanted=["method","precision","recall","fpr","pr_auc","macro_f1","latency_ms","fp","fn"]
        if r["metrics"]:
            st.dataframe(pd.DataFrame(r["metrics"]).reindex(columns=wanted).rename(columns={"fp":"Faux positifs (FP)","fn":"Faux négatifs (FN)"}),hide_index=True,use_container_width=True)
        if r["class_recall"]:
            st.subheader("Rappel par famille")
            st.dataframe(pd.DataFrame(r["class_recall"]),hide_index=True,use_container_width=True)
        matrices=[row for row in r["metrics"] if row.get("confusion") and row.get("confusion_labels")]
        if matrices:
            chosen=st.selectbox("Matrice de confusion du test",[row["method"] for row in matrices],format_func=METHODS.get)
            chosen_row=next(row for row in matrices if row["method"]==chosen)
            lab=chosen_row["confusion_labels"]
            st.dataframe(pd.DataFrame(chosen_row["confusion"],index=lab,columns=lab))
        st.subheader("Apport du mode hybride")
        st.json(r["hybrid_delta"],expanded=True)

with tab3:
    st.markdown("""
Le split officiel et le corpus complet sont **deux expériences**, jamais mélangées.
Le réglage se fait sur la validation. Ici, aucun fichier importé ne sert à réentraîner les modèles.

- **Attaque classifiée** : alerte supervisée, avec une famille proposée.
- **Anomalie à vérifier** : écart au trafic normal selon Isolation Forest, sans famille supposée.
- **TreeSHAP** : contributions au score brut binaire XGBoost pour les alertes classifiées, pas une explication d'Isolation Forest.
- **Ne pas extrapoler au SOC** : trafic expérimental historique. Ni capture PCAP, ni collecte réseau, ni blocage automatique.
""")
