import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle
FS=6.4
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':FS,'mathtext.fontset':'dejavusans'})
W,H=3.35,4.7
fig=plt.figure(figsize=(W,H)); ax=fig.add_axes([0,0,1,1]); ax.set_xlim(0,100); ax.set_ylim(0,150); ax.axis('off')
xG,xV=24,76; LH=3.4
def box(x,y,w,lines,fs=FS,fc='white',bold0=False):
    h=len(lines)*LH+1.6
    ax.add_patch(FancyBboxPatch((x-w/2,y-h/2),w,h,boxstyle='round,pad=0.25,rounding_size=1.0',fc=fc,ec='black',lw=0.5,zorder=3))
    n=len(lines)
    for i,l in enumerate(lines):
        ax.text(x,y+(n-1)/2*LH-i*LH,l,ha='center',va='center',fontsize=fs,zorder=4,fontweight='bold' if (bold0 and i==0) else 'normal')
def band(y0,y1,title):
    ax.add_patch(Rectangle((0.5,y0),99,y1-y0,fc='#eeeeee',ec='none',zorder=0))
    ax.text(2,y1-1.2,title,fontsize=FS,fontweight='bold',va='top',zorder=4)
def arrow(y,lr,label,sub=None,dashed=False):
    a,b=(xG,xV) if lr else (xV,xG)
    ax.annotate('',xy=(b,y),xytext=(a,y),arrowprops=dict(arrowstyle='<|-|>' if dashed else '-|>',lw=0.6,color='black',ls='--' if dashed else '-',mutation_scale=6),zorder=4)
    ax.text(50,y+1.0,label,ha='center',va='bottom',fontsize=FS,zorder=4)
    if sub: ax.text(50,y-1.0,sub,ha='center',va='top',fontsize=FS-0.6,color='#333',zorder=4)
for x in (xG,xV): ax.plot([x,x],[1,140],color='#999',lw=0.45,ls=(0,(3,2)),zorder=1)
box(xG,144.5,44,['Ground side (GSG)',r'identity $(sk_G,pk_G)$, peer $pk_V$'],bold0=True)
box(xV,144.5,44,['Vehicle side (VSG)',r'identity $(sk_V,pk_V)$, peer $pk_G$'],bold0=True)
band(120,138,'Phase 0 — pairing (once, trusted local channel)')
box(xG,130.5,40,[r'$(sk_G,pk_G)\leftarrow$ Ed25519.KeyGen'])
box(xV,130.5,40,[r'$(sk_V,pk_V)\leftarrow$ Ed25519.KeyGen'])
arrow(123,True,'',None,dashed=True); ax.text(50,124,r'exchange $pk_G,\ pk_V$ only',ha='center',va='bottom',fontsize=FS-0.6,zorder=4)
band(27,118.5,'Phase 1 — session keys (per mission, before arming)')
box(xG,108,44,[r'$e_G \leftarrow$ scalar, $E_G=e_G\cdot B$',r'$N_G \leftarrow \{0,1\}^{128}$'])
arrow(98,True,r'$M_1 = N_G \,\|\, E_G$','48 bytes')
box(xV,86,46,[r'$e_V,\ E_V,\ N_V$ as above',r'$TH = N_G\|E_G\|N_V\|E_V$',r'$\sigma_V=\mathrm{Sign}(sk_V,\ \ell_V\|TH)$'])
arrow(75,False,r'$M_2 = N_V \,\|\, E_V \,\|\, \sigma_V$','112 bytes')
box(xG,63,46,[r'$TH = N_G\|E_G\|N_V\|E_V$',r'verify $\sigma_V$ with $pk_V$',r'$\sigma_G=\mathrm{Sign}(sk_G,\ \ell_G\|TH)$'])
arrow(52,True,r'$M_3 = \sigma_G$',r'64 bytes (covers the fresh $N_V$)')
box(xV,45.5,40,[r'verify $\sigma_G$ with $pk_G$'])
box(50,34.5,96,[r'both: $ss = \mathrm{X25519}(e_{own},E_{peer})$',r'$K_{up}\|K_{down}\|SID = \mathrm{Ascon\text{-}XOF128}(ss\|TH)$, 128|128|64 bits',r'then erase $e_{own}$ and $ss$'],fc='#fafafa')
band(0.5,26,'Phase 2 — protected traffic (until disarm)')
arrow(15,True,r'$hdr \| (ID_G\|ctr) \| \mathrm{AEAD}_{K_{up}}(payload\|CRC;\ AD{=}hdr)$','first valid frame confirms the key to the vehicle')
arrow(4.8,False,r'$hdr \| (ID_V\|ctr) \| \mathrm{AEAD}_{K_{down}}(payload\|CRC;\ AD{=}hdr)$','first valid frame confirms the key to the ground side')
fig.savefig('fig4.png',dpi=600); fig.savefig('fig4.pdf'); fig.savefig('fig4.svg')
