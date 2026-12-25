"""A deterministic virtual instrument. All exciter, resonance and room signals are calculated locally."""
import numpy as np
from scipy import signal
from functools import lru_cache
from score import events,write
F=44100
R=F//2
tau=np.pi*2
def frames(ms):return round(ms*.001*F)
def filt(y,hz,kind='lowpass',order=2):
    return signal.sosfilt(signal.butter(order,hz,kind,fs=F,output='sos'),y,axis=0)
def attack(t,a):
    return np.sin(np.minimum(1,t/a)*np.pi/2)**2
def env(t,a,decay,hold=0,release=.028):
    return attack(t,a)*np.exp(-np.maximum(t-a-hold,0)/decay)*attack(t[-1]-t,release)
def noise(t,r,lo,hi):
    z=filt(r.normal(size=t.size),[lo,hi],'bandpass')
    return z/(np.std(z)+1e-9)
def oscill(t,f,bend=0,port=.033):
    # Exponential pitch settling, integrated into phase instead of multiplying time by pitch.
    return tau*f*(t+np.expm1(np.log(2)*bend/12)*port*(-np.expm1(-t/port)))
def key(bank,t,f,kind,bend,level,rng):
    length=t[-1]
    p=oscill(t,f,bend+(0 if kind=='h' else .11),.031 if kind!='b' else .047)
    def resonator(rows):
        return sum(a*np.sin(k*p)*np.exp(-t/d) for k,a,d in rows if k*f<9600)
    def vowel(amount):
        # Broad synthetic vowel resonances. Detuning and breath differ on each partial.
        q=p+.014*np.sin(t*tau*4.5)
        out=np.zeros_like(t)
        for k in range(1,min(17,int(6200/f)+1)):
            v=k*f
            amp=(.85/k**1.48+.235*np.exp(-((v-690)/233)**2)+.104*np.exp(-((v-1140)/187)**2)+.041*np.exp(-((v-2580)/245)**2))
            out+=amp*(np.sin(q*k+amount*np.sin(17*t))+.46*np.sin(q*k*.9953+.4)+.39*np.sin(q*k*1.0043-1))
        return out*.55
    if kind=='h':
        # Sustain layers are restrained, to keep a single harmonic outline in mono.
        y=vowel(.19) if bank==5 else (.67*np.sin(p)+.25*np.sin(1.003*p)+.21*np.sin(.996*p+.35)+.14*np.sin(p*2.003))
        return y*env(t,.075 if bank==5 else .052,length*.66,0,length*.53)
    short=kind=='m'
    b=kind=='b'
    bright=kind=='s'
    urgent=kind=='a'
    # An initial impulse and sympathetic partials are separate from the pitched body.
    if bank==0:
        y=resonator([(1,.82,.31),(1.003,.15,.25),(2.008,.31,.122),(2.763,.235,.068),(4.12,.145,.061),(5.39,.102,.033),(6.012,.079,.086)])
        y+=.24*np.sin(p+.9*np.exp(-t/.036)*np.sin(2.01*p))*np.exp(-t/.24)
        y+=.13*noise(t,rng,1550,6100)*np.exp(-t/.009)
        y+=.155*np.sin(3.002*p+.32*np.sin(p*3))*env(t,.017,.195)
        a=.0042
    elif bank==1:
        y=resonator([(1,1,.134),(1.995,.13,.092),(3.91,.203,.028),(6.31,.072,.018)])
        y+=.26*np.sin(p+.45*np.sin(p)*np.exp(-t/.047))*np.exp(-t/.14)
        y+=.26*noise(t,rng,520,2430)*np.exp(-t/.012)
        a=.0033
    elif bank==2:
        y=np.sin(p+.55*np.sin(p*3.001)*np.exp(-t/.082))*np.exp(-t/.335)
        y+=resonator([(1.006,.30,.288),(2.002,.21,.162),(3.58,.124,.11),(5.038,.08,.076),(6.765,.031,.04)])
        y+=.095*np.sin(2*p+.28*np.sin(31*t))*np.exp(-t/.31)
        a=.0063
    elif bank==3:
        # A brief FM chirp feeds an 11-bit stepped wavetable-like stage at 11,025 Hz.
        w=p+.88*np.sin(p*1.999)*np.exp(-t/.037)
        y=.84*np.sin(w)+.25*np.sin(p*2)+.17*np.sin(p*3)+.09*np.sin(p*4)
        y*=env(t,.0018,.165,min(.029,length/5),.021)
        y=np.repeat(np.round(y[::4]*1023)/1023,4)[:len(t)]
        y=filt(y,4750,order=4)
        a=.0017
    elif bank==4:
        s=oscill(t,f,.96,.011)
        y=np.sin(s+.45*np.sin(s*1.004))*np.exp(-t/.09)
        y+=resonator([(1.45,.25,.029),(2.59,.22,.032),(3.99,.17,.023),(7.2,.09,.014)])
        y+=.24*noise(t,rng,690,4260)*np.exp(-t/.013)
        t2=np.maximum(t-.031,0)
        y+=.29*(np.sin(1.99*tau*f*t2)+.43*noise(t,rng,1200,5800))*env(t2,.0018,.019)
        a=.0019
    else:
        y=(.62*np.sin(p+.23*np.sin(2*p)*np.exp(-t/.023))+.24*np.sin(2.001*p)*np.exp(-t/.092))*np.exp(-t/.239)
        y+=vowel(.06)*.6*env(t,.052,length*.35,.012,length*.43)
        y+=.027*noise(t,rng,580,2140)*np.exp(-t/.063)
        a=.011
    if b:
        y=.51*y+.76*np.sin(p+.2*np.sin(p))*np.exp(-t/.204)
        a=max(a,.006)
    if bright:
        y=.56*y+.46*np.sin(p*2.002)*np.exp(-t/.089)
    if urgent:
        # More energy in the body and a delayed, roughened overtone.
        # Urgency is primarily in the pattern, not extra level.
        flutter=(1-(.09 if level<5 else .17)*np.sin(tau*27*t)**2)
        grow=attack(t,.024)
        core=np.sin(p+.42*np.sin(2*p))+.21*grow*np.sin(p*2.016)+.115*grow*np.sin(3.013*p)
        core*=env(t,.007,.19 if level<5 else .24,.017,min(.058,length*.43))*flutter
        y=y*.65+core*(.52 if level<=3 else .68)
        a=min(a,.005)
    if short:
        y*=np.exp(-t/.115);a=min(a,.004)
    y*=attack(t,a)*attack(t[-1]-t,min(.135,length*(.24 if urgent else .37)))
    return y
def place(buf,start,y,volume,pan):
    i=frames(start);len1=min(len(y),len(buf)-i)
    if len1<=0:return
    row=y[:len1]*volume
    buf[i:i+len1,0]+=row*np.sqrt(1-pan)
    buf[i:i+len1,1]+=row*np.sqrt(1+pan)
def click(buf,when,hz,vol,pan,r,mode):
    # Two resonant contacts around a short burst, no recorded foley.
    t=np.arange(frames(84))/F
    u=t*tau*hz
    z=.5*np.sin(u)+.43*np.sin(1.647*u)+.29*np.sin(2.23*u)
    z+=.64*noise(t,r,640,5650)
    place(buf,when,z*env(t,.00072,.0058 if mode==1 else .0034),vol,pan)
def detail(y,name,bank,r,times):
    # Metal switch, lifting mechanism, sweep and settling ember textures.
    on=name in ('activate','first-run','resumed','setup-ready','offline-ready')
    off=name in ('deactivate','quarantined','scan-stopped')
    if on or off or name in ('restored-file','report-saved'):
        at=4 if on or name=='restored-file' else min(max(times)+19,385)
        a=[.242,.123,.085,.123,.31,.113][bank]
        click(y,at,1048 if on else 756,a,-.11,r,0)
        click(y,at+(38 if on else 24),1825 if on else 518,a*.63,.14,r,1)
    if name in ('scan-start','scan-stopped','quarantined','restored-file','first-run','disconnected','activate'):
        length={'first-run':843,'activate':350,'quarantined':179}.get(name,156)
        t=np.arange(frames(length))/F
        u=t/t[-1]
        up=name not in ('quarantined','scan-stopped','disconnected')
        a,b=(460,1940) if up else (1620,380)
        p=tau*t*(a+(b-a)*u/2)
        wash=noise(t,r,520,3510)*.63+np.sin(p)*.35
        vol=.061 if name in ('first-run','activate') else .077
        place(y,8,wash*np.sin(np.pi*u)**2,vol,.12)
    if bank==0 and name in ('activate','deactivate','first-run','setup-ready','resumed','offline-ready'):
        # A narrow band of silver rides above the chord and fades with the upper key.
        climb = name != 'deactivate'
        t=np.arange(frames(641 if climb else 417))/F
        carrier=oscill(t,880 if climb else 587.33,.12)
        icy=(np.sin(carrier*2.002)+.42*np.sin(carrier*2.996)+.64*np.sin(carrier*2.007))
        shiver=(.53+.47*np.sin(13*t+.5)**2)*env(t,.036,.223,0,.17)
        place(y,319 if climb else 58,icy*shiver,.105 if climb else .082,.09)
    if bank==1 and (on or off or name in ('scan-finished','updated')):
        for j in range(5):
            click(y,float(r.uniform(20,400 if on else 179)),r.uniform(560,1520),r.uniform(.013,.055),r.uniform(-.4,.4),r,1)
    if bank==4 and name in ('quarantined','restored-file','deactivate','activate','report-saved'):
        t=np.arange(frames(109))/F
        solenoid=(np.sin(oscill(t,203,4.4,.016))+.28*np.sin(t*tau*374))*env(t,.0014,.024)
        place(y,2 if on else max(times),solenoid,.43,0)
@lru_cache(None)
def room(bank):
    # Synthetic decaying diffusion with discrete short reflections. No IRs or audio inputs.
    room_ms=[303,162,430,118,114,510][bank]
    r=np.random.default_rng(7781+bank)
    t=np.arange(frames(room_ms))/F
    z=np.zeros((len(t),2))
    for i in range(2):
        a=filt(r.normal(size=len(t)),[290,4900],'bandpass')*np.exp(-t/(room_ms*.000178))*attack(t,.017)
        a/=np.sqrt((a*a).sum())
        z[:,i]=a*.48
        for j,d in enumerate([13,22,37,54,81]):
            z[frames(d+2.5*i*(-1)**j),i]+=[.55,-.36,.29,.24,.16][j]
    return z
def loudness_window(x,hz=F):
    # Highest short-window RMS of a mono mix. A consistent design meter, not LUFS.
    count=round(.100*hz)
    x=x.mean(axis=1) if x.ndim==2 else x
    z=np.cumsum(np.r_[0.,x*x])
    return 10*np.log10(np.max(z[count:]-z[:-count])/count+1e-15)
def peakdb(x):return 20*np.log10(max(np.max(abs(x)),1e-10))
def pcm16(x,seed):
    r=np.random.default_rng(seed)
    d=r.random(x.shape)-r.random(x.shape)
    d*=np.minimum(1,abs(x)*65536)
    z=np.rint(x*32767+d)
    assert np.max(abs(z))<32767
    z[:3]=0;z[-3:]=0
    return z.astype('<i2')
def render(bank,index):
    item=events[index]
    name=item[1];prio=item[4]
    r=np.random.default_rng(200101+index+bank*101)
    lines=write(bank)[name]
    tempo=[1,.94,1.04,.85,.83,1.075][bank] if not prio else 1
    tail=[1,.82,1.14,.71,.64,1.16][bank]
    if prio:tail=1
    transpose=[0,-2,2,3,-3,-1][bank] if not prio else [0,-1,1,2,-2,0][bank]
    score=[(9+t*tempo,p,d*tail,v,k,b) for t,p,d,v,k,b in lines if k!='h' or bank not in (3,4)]
    end=max(t+d for t,p,d,v,k,b in score)
    n=frames(end+[115,65,223,52,46,202][bank])
    buf=np.zeros((n,2))
    for j,(at,p,d,v,k,b) in enumerate(score):
        t=np.arange(frames(d))/F
        f=440*2**((62+p+transpose-69)/12)
        pan=(.065 if prio else .179)*np.sin(j*4.19-.87)
        tone=key(bank,t,f,k,b,prio,r)
        place(buf,at,tone,v,pan)
    detail(buf,name,bank,r,[v[0] for v in score])
    # Stereo reflections are fed from the center to keep the melody solid in mono.
    dry=buf.mean(axis=1)
    wet=[.216,.11,.216,.103,.092,.248][bank]*(.57 if prio else 1)
    if name=='first-run':wet*=1.28
    for c in range(2):
        buf[:,c]+=wet*signal.fftconvolve(dry,room(bank)[:,c])[:n]
        if bank in (2,5) and not prio:
            k=frames([109,141][c]);buf[k:,c]+=.115*dry[:-k]
    buf=filt(buf,89,'highpass')
    buf=filt(buf,[8030,5630,8380,6550,7200,6330][bank],order=4)
    buf=filt(np.tanh(buf*.73),54,'highpass')
    buf*=attack(np.arange(n-1,-1,-1)/F,min(.086,.19*n/F))[:,None]
    # Trim below -69 dB relative to the largest sample, then leave a 22 ms safety margin.
    last=np.flatnonzero(np.max(abs(buf),axis=1)>np.max(abs(buf))*.000355)[-1]
    buf=buf[:last+frames(22)]
    buf*=attack(np.arange(len(buf)-1,-1,-1)/F,.013)[:,None]
    target={0:-22.6,1:-23.4,2:-22,3:-21,4:-20.2,5:-19.7}[prio]
    if name in ('updated','scan-start','report-saved','disconnected','scan-stopped'):target-=2.4
    if name in ('quarantined','restored-file','offline-ready'):target-=.9
    if name=='first-run':target-=.6
    gain=min(target-loudness_window(buf),-5-peakdb(buf))
    master=buf*10**(gain/20)
    desktop=signal.resample_poly(master,1,2,axis=0,window=('kaiser',9.0))
    mono=desktop.mean(axis=1)
    seed=500*bank+index
    return pcm16(desktop,seed),pcm16(mono,seed+20000),pcm16(master,seed+40000)
