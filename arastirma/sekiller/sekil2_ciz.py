import numpy as np, pandas as pd, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt, sys
d=pd.read_csv(sys.argv[1]); P=d.etiket.sum()
def cov(col,e): return 100*sum(g.nlargest(int(len(g)*e/100),col).etiket.sum() for _,g in d.groupby("anlik_goruntu"))/P
cols=["Gradient boosting (proposed)","Gradient boosting, without EPSS","EPSS","CVSS"]
for c in cols: print(c,[round(cov(c,k),1) for k in (1,5,10)])
efor=np.r_[np.linspace(0.1,2,20),np.linspace(2.5,20,36)]
plt.rcParams.update({"font.family":"DejaVu Serif","font.size":10})
plt.figure(figsize=(6.5,4.0))
for c,s in zip(cols,["-","--","-.",":"]): plt.plot(efor,[cov(c,e) for e in efor],s,lw=1.8,label=c)
plt.xlabel("Effort: share of CVEs patched each month (%)"); plt.ylabel("Coverage: exploited CVEs captured (%)")
plt.grid(alpha=.3); plt.legend(loc="lower right"); plt.tight_layout(); plt.savefig(sys.argv[2],dpi=300)
