import numpy as np, pandas as pd, warnings, sys
from sklearn.ensemble import HistGradientBoostingClassifier
warnings.filterwarnings("ignore")
tr = pd.read_csv("veri_v2/egitim.csv.gz", low_memory=False)
te = pd.read_csv("veri_v2/test.csv.gz", low_memory=False)
KAT = ["av","ac","pr","ui","s","c","i","a"]
def liste(s): return [] if pd.isna(s) or s=="" else str(s).split(";")
CWE_TOP = pd.Series([x for s in tr.cwe for x in liste(s)]).value_counts().head(30).index
SAT_TOP = pd.Series([x for s in tr.satici for x in liste(s)]).value_counts().head(50).index
def ozellik(df, epss=True):
    X={}
    X["cvss"]=df.cvss_skor.fillna(0); X["cvss_ist"]=df.cvss_istismar_alt.fillna(0)
    X["cvss_etki"]=df.cvss_etki_alt.fillna(0); X["cvss_yok"]=df.cvss_skor.isna().astype(int)
    X["log_yas"]=np.log1p(df.cve_yasi_gun.clip(lower=0))
    if epss:
        X["epss"]=df.epss_skor.fillna(0); X["epss_yuzde"]=df.epss_yuzdelik.fillna(0)
        X["epss_yok"]=df.epss_skor.isna().astype(int)
    for k in KAT:
        for v in tr[k].dropna().unique(): X[f"{k}_{v}"]=(df[k]==v).astype(np.int8)
    cw=df.cwe.fillna("").map(lambda s:set(s.split(";"))); sa=df.satici.fillna("").map(lambda s:set(s.split(";")))
    for c in CWE_TOP: X[f"cwe_{c}"]=cw.map(lambda z:c in z).astype(np.int8)
    for s in SAT_TOP: X[f"sat_{s}"]=sa.map(lambda z:s in z).astype(np.int8)
    return pd.DataFrame(X,index=df.index)
ytr,yte=tr.etiket.values,te.etiket.values; w=tr.ornek_agirligi.values
w_den=np.where(ytr==1,w[ytr==0].sum()/ytr.sum(),w)
t={}
for epss in [True,False]:
    m=HistGradientBoostingClassifier(learning_rate=0.05,max_iter=300,max_leaf_nodes=15,l2_regularization=1.0,random_state=42)
    m.fit(ozellik(tr,epss),ytr,sample_weight=w_den)
    t["Gradient boosting (proposed)" if epss else "Gradient boosting, without EPSS"]=m.predict_proba(ozellik(te,epss))[:,1]
t["EPSS"]=te.epss_skor.fillna(0).values; t["CVSS"]=te.cvss_skor.fillna(0).values
pd.DataFrame(t).assign(anlik_goruntu=te.anlik_goruntu.values,etiket=yte).to_csv(sys.argv[1],index=False)
