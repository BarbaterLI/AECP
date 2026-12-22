/* img.c — malware-to-image visualization data (v1.1 ★):
 * byte-plot (Nataraj 2011) + byte-entropy heatmap (Saxe & Berlin 2015).
 * Renders as PBM->inline base64 PNG? No: we emit compact raw arrays; the HTML
 * renders via <canvas> from base64. We produce base64-encoded grayscale strip. */
#include "report.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* encode arbitrary bytes as base64 into sbuf */
static void b64_append(sbuf *b, const unsigned char *d, size_t n){
    static const char t[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;
    for(i=0;i+3<=n;i+=3){
        sb_putc(b,t[d[i]>>2]); sb_putc(b,t[(d[i]&3)<<4|d[i+1]>>4]);
        sb_putc(b,t[(d[i+1]&15)<<2|d[i+2]>>6]); sb_putc(b,t[d[i+2]&63]);
    }
    if(n-i==1){ sb_putc(b,t[d[i]>>2]); sb_putc(b,t[(d[i]&3)<<4]); sb_putn(b,"==",2); }
    else if(n-i==2){ sb_putc(b,t[d[i]>>2]); sb_putc(b,t[(d[i]&3)<<4|d[i+1]>>4]);
        sb_putc(b,t[(d[i+1]&15)<<2]); sb_putc(b,'='); }
}

/* import-count x file-entropy scatter for a batch of files (v1.2 ★)
 * rows: (path, imports, entropy) rendered as SVG dots — one screen shows
 * family shapes (packed cluster hi-entropy/lo-imports corner). */
void report_scatter_embed(const char *const *paths, size_t n, sbuf *html){
    if(n<1) return;
    sb_puts(html,"<div class=card><h3>import × entropy 散点 / scatter（自创视图：家族形态一屏）</h3>"
        "<svg id=ie viewBox='0 0 460 240' style='width:100%;height:260px;border:1px solid #2a313a'>"
        "<line x1='40' y1='210' x2='440' y2='210' stroke='#2a313a'/>"
        "<line x1='40' y1='210' x2='40' y2='10' stroke='#2a313a'/>"
        "<text x='240' y='230' fill='#8b96a3' font-size='10' text-anchor='middle'>imports →</text>"
        "<text x='12' y='120' fill='#8b96a3' font-size='10' transform='rotate(-90 12 120)'>entropy ↑</text>");
    size_t maximp=4;
    double *imps=calloc(n,sizeof(double)), *ents=calloc(n,sizeof(double));
    for(size_t i=0;i<n;i++){
        pe_obj *p=pe_load(paths[i]);
        if(!p||!p->secs){ if(p) pe_free(p); imps[i]=-1; continue; }
        pe_parse_all(p);
        size_t cnt=0;
        for(size_t k=0;k<p->nimp;k++) cnt+=p->imports[k].nf;
        imps[i]=(double)cnt;
        ents[i]=p->file_entropy;
        if(cnt>maximp) maximp=cnt;
        pe_free(p);
    }
    for(size_t i=0;i<n;i++){
        if(imps[i]<0) continue;
        int x=40+(int)(imps[i]/(double)(maximp?maximp:1)*380);
        int y=210-(int)(ents[i]/8.0*195);
        if(y<10){ y=10; }
        if(x>436){ x=436; }
        sb_printf(html,"<circle cx='%d' cy='%d' r='4' fill='#4f9cf7' opacity='0.8'>"
            "<title>%s: imports=%d entropy=%.2f</title></circle>",
            x,y,paths[i],(int)imps[i],ents[i]);
    }
    free(imps); free(ents);
    sb_puts(html,"</svg><div style='color:#8b96a3;font-size:12px'>"
        "右上=复杂高熵工具；右下=大而平（数据为主）；左上=少导入高熵=壳/加密器特征</div></div>");
}
void report_image_embed(const pe_obj *p, sbuf *html){
    if(!p->data||p->size<256) return;
    /* byte-plot: downsample to 256x256 grayscale; stride sampling */
    unsigned char img[256*256];
    memset(img,0,sizeof img);
    size_t total=p->size;
    for(size_t i=0;i<256*256;i++){
        size_t src=i*(total/(256*256?256*256:1));
        img[i]=p->data[src<total?src:total-1];
    }
    /* emit as data-uri PNG? No PNG encoder in house; use inline JS canvas from b64 raw */
    sb_puts(html,"<div class=card><h3>Malware-to-image：byte-plot（Nataraj 2011）</h3>"
        "<canvas id=bp width=256 height=256 style='image-rendering:pixelated;width:256px;height:256px;"
        "border:1px solid #2a313a'></canvas>"
        "<div style='color:#8b96a3;font-size:12px'>灰度=字节值；家族形态一屏可见</div>"
        "<script>(function(){var c=document.getElementById('bp');"
        "var b64=\"");
    b64_append(html,img,sizeof img);
    sb_puts(html,"\";var bin=atob(b64);var g=c.getContext('2d');var im=g.createImageData(256,256);"
        "for(var i=0;i<65536;i++){var v=bin.charCodeAt(i);im.data[i*4]=v;im.data[i*4+1]=v;"
        "im.data[i*4+2]=v;im.data[i*4+3]=255;} g.putImageData(im,0,0);})();</script></div>");
    /* byte-entropy heatmap: 16x16 grid, per-cell entropy over window of 1024 bytes */
    unsigned char hm[256];
    for(int cy=0;cy<16;cy++)for(int cx=0;cx<16;cx++){
        size_t cell=256*1024; /* ideal cell size; clamp */
        size_t off=((size_t)(cy*16+cx)*cell);
        size_t n=cell;
        if(off+n>total) n=total>off?total-off:0;
        double e=0;
        if(n>=64){ e=entropy_buf(p->data+off,n); }
        else if(total>=64) e=entropy_buf(p->data,1024<total?1024:total);
        hm[cy*16+cx]=(unsigned char)(e*31); /* 0..31 scale */
    }
    sb_puts(html,"<div class=card><h3>字节熵热图（Saxe &amp; Berlin 2015）</h3>"
        "<canvas id=eh width=16 height=16 style='image-rendering:pixelated;width:256px;height:256px;"
        "border:1px solid #2a313a'></canvas>"
        "<script>(function(){var c=document.getElementById('eh');"
        "var b64=\"");
    b64_append(html,hm,sizeof hm);
    sb_puts(html,"\";var bin=atob(b64);var g=c.getContext('2d');var im=g.createImageData(16,16);"
        "for(var i=0;i<256;i++){var v=bin.charCodeAt(i)*8;im.data[i*4]=v<256?255-v:0;"
        "im.data[i*4+1]=v;im.data[i*4+2]=v<80?255-v:0;im.data[i*4+3]=255;}"
        "g.putImageData(im,0,0);})();</script></div>");
}
