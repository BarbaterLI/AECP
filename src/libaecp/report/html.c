/* html.c — self-contained HTML report (inline CSS, no external refs; AUD-01 footer) */
#include "report.h"
#include "../pe/disasm.h"
#include "../rules/rules.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static void esc_html(sbuf *b, const char *s){
    for(const char *c=s?s:"";*c;c++){
        if(*c=='&') sb_putn(b,"&amp;",5);
        else if(*c=='<') sb_putn(b,"&lt;",4);
        else if(*c=='>') sb_putn(b,"&gt;",4);
        else if(*c=='"') sb_putn(b,"&quot;",6);
        else sb_putc(b,*c);
    }
}
static void h2(sbuf *b,const char *t){ sb_puts(b,"<h2>"); esc_html(b,t); sb_puts(b,"</h2>\n"); }
static void kv(sbuf *b,const char *k,const char *v){
    sb_puts(b,"<div class=kv><span>"); esc_html(b,k); sb_puts(b,"</span><b>");
    esc_html(b,v&&*v?v:"—"); sb_puts(b,"</b></div>\n");
}
static void pill(sbuf *b,int sev){
    static const char *cls[4]={"p-info","p-low","p-medium","p-high"};
    static const char *nm[4]={"info","low","medium","high"};
    sb_printf(b,"<span class='pill %s'>%s</span>",cls[sev],nm[sev]);
}
typedef struct { sbuf *o; int first; } rowctx;
static void emit_ind_row(const char *id,int sev,const char *zh,const char *en,void *ctx){
    rowctx *r=ctx; sbuf *b=r->o;
    sb_puts(b,"<div class=row>"); pill(b,sev);
    sb_printf(b,"<code>%s</code> <span class=zh>",id); esc_html(b,zh);
    sb_printf(b,"</span> <span class=en>"); esc_html(b,en); sb_puts(b,"</span></div>\n");
}
static void emit_rule_row(const aecp_rule *k,void *ctx){ emit_ind_row(k->id,k->sev,k->zh,k->en,ctx); }
struct hitsref2 { const aecp_rule *h[64]; int n; };
static void collect_rule_into(const aecp_rule *r,void *ctx){
    struct hitsref2 *hr=ctx;
    if(hr->n<64) hr->h[hr->n++]=r;
}
struct sigrowctx { sbuf *o; int *n; };
static void emit_sig_row(const char *name,int sev,void *ctx){
    struct sigrowctx *sr=ctx;
    sbuf *b=sr->o;
    sb_puts(b,"<div class=row>"); pill(b,sev);
    sb_puts(b,"<span class=zh>"); esc_html(b,name);
    sb_puts(b,"</span> <span class=en>byte signature</span></div>\n");
    (*sr->n)++;
}

void report_html(const report_ctx *rc, sbuf *out){
    const pe_obj *p=rc->pe;
    int score=report_risk_score(rc);
    sb_puts(out,
"<!doctype html><html lang=zh><head><meta charset=utf-8><title>AECP Report</title><style>"
":root{--bg:#111418;--fg:#d7dde3;--card:#1a1f26;--acc:#4f9cf7;--hi:#e05555;--ok:#57b569}"
"body{background:var(--bg);color:var(--fg);font:14px/1.6 system-ui,sans-serif;margin:0;padding:24px}"
".wrap{max-width:1000px;margin:auto}h1{font-size:22px}h2{font-size:15px;color:var(--acc);"
"border-bottom:1px solid #2a313a;padding-bottom:6px;margin-top:28px}"
".card{background:var(--card);border-radius:10px;padding:16px 20px;margin:14px 0}"
".kv{display:flex;justify-content:space-between;padding:3px 0;border-bottom:1px dashed #232a33}"
".kv span{color:#8b96a3}.kv b{font-weight:600;word-break:break-all;text-align:right}"
".gauge{display:flex;align-items:center;gap:18px}.g{width:110px;height:110px;border-radius:50%;"
"display:flex;align-items:center;justify-content:center;font-size:26px;font-weight:700}"
"table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:5px 8px;"
"border-bottom:1px solid #232a33}th{color:#8b96a3;font-weight:500}"
"td{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}"
".pill{display:inline-block;padding:1px 10px;border-radius:99px;font-size:11px;margin:2px 0}"
".p-info{background:#23303a}.p-low{background:#2b3b23}.p-medium{background:#5a4a1c}.p-high{background:#5c2020}"
".row{padding:6px 0;border-bottom:1px dashed #232a33}.row code{color:var(--acc);font-size:12px}"
".row .zh{font-weight:600}.row .en{color:#8b96a3;font-size:12px}.pill{margin-right:8px}"
".foot{margin-top:40px;padding:14px;border-top:1px solid #2a313a;color:#8b96a3;font-size:12px}"
"</style></head><body><div class=wrap>");
    sb_puts(out,"<h1>AECP 静态体检报告 / Static Analysis Report</h1>");
    const char *col = score>=60?"var(--hi)":score>=25?"#d7a447":"var(--ok)";
    sb_puts(out,"<div class=card><div class=gauge>");
    sb_printf(out,"<div class=g style='background:conic-gradient(%s %d%%,#242a31 0)'>"
        "<div style='width:86px;height:86px;border-radius:50%%;background:var(--card);"
        "display:flex;align-items:center;justify-content:center'>%d</div></div>",col,score,score);
    sb_puts(out,"<div><div style='font-size:16px;font-weight:600'>风险分 / Risk Score</div>"
        "<div style='color:#8b96a3'>0–100 · ≥60 高风险：勿在宿主机伴随运行（见页脚）</div></div>"
        "</div></div>");
    h2(out,"文件 / File");
    sb_puts(out,"<div class=card>");
    kv(out,"路径 / Path",p->path);
    char sz[32]; snprintf(sz,sizeof sz,"%zu bytes",p->size); kv(out,"大小 / Size",sz);
    kv(out,"MD5",p->md5); kv(out,"SHA-256",p->sha256); kv(out,"imphash",p->imphash);
    kv(out,"机器 / Machine",pe_machine_name(p->machine));
    kv(out,"子系统 / Subsystem",pe_subsys_name(p->subsys));
    kv(out,"入口 RVA / Entry RVA","—"); /* numeric below */
    kv(out,".NET 托管 / Managed",p->is_managed?"yes":"no");
    kv(out,"PDB",p->pdb_path?p->pdb_path:"");
    kv(out,"UAC Manifest",p->manifest_uac?p->manifest_uac:"");
    kv(out,"产品 / Product",p->product?p->product:"");
    kv(out,"TLS 回调数 / TLS callbacks",p->ntls?"present":"none");
    kv(out,"Overlay",p->overlay_size?"present":"none");
    sb_puts(out,"</div>");
    h2(out,"节表 / Sections");
    sb_puts(out,"<div class=card><table><tr><th>name</th><th>vaddr</th><th>vsize</th>"
        "<th>rsize</th><th>entropy</th><th>flags</th></tr>");
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        sb_printf(out,"<tr><td>%s</td><td>%u</td><td>%u</td><td>%u</td><td>%.2f</td>"
            "<td>%s%s%s</td></tr>",s->name,s->vaddr,s->vsize,s->rsize,s->entropy,
            pe_sec_exec(s)?"X":"-",pe_sec_write(s)?"W":"-",pe_sec_read(s)?"R":"-");
    }
    sb_puts(out,"</table></div>");
    h2(out,"导入表 / Imports");
    sb_puts(out,"<div class=card><table><tr><th>DLL</th><th>count</th><th>functions</th></tr>");
    for(size_t i=0;i<p->nimp;i++){
        sb_puts(out,"<tr><td>"); esc_html(out,p->imports[i].dll);
        if(p->imports[i].delayed) sb_puts(out," <span class='pill p-low'>delayed</span>");
        sb_printf(out,"</td><td>%zu</td><td style='font-size:11px'>",p->imports[i].nf);
        size_t lim=p->imports[i].nf<24?p->imports[i].nf:24;
        for(size_t k=0;k<lim;k++){
            if(k) sb_puts(out,", ");
            if(p->imports[i].fns[k].name) esc_html(out,p->imports[i].fns[k].name);
            else sb_printf(out,"#%u",p->imports[i].fns[k].ord);
        }
        if(p->imports[i].nf>lim) sb_printf(out," …(+%zu)",p->imports[i].nf-lim);
        sb_puts(out,"</td></tr>");
    }
    sb_puts(out,"</table></div>");
    if(rc->dg){
        h2(out,"调用文件 / Called files — 静态推断 (heuristic)");
        sb_puts(out,"<div class=card><table><tr><th>name</th><th>resolved</th>"
            "<th>conf</th><th>hijack</th></tr>");
        for(size_t i=0;i<rc->dg->n;i++){
            const dep_node *d=&rc->dg->nodes[i];
            sb_puts(out,"<tr><td>"); esc_html(out,d->name);
            sb_puts(out,"</td><td>"); esc_html(out,d->resolved?d->resolved:"");
            sb_printf(out,"</td><td>%.2f</td><td>%s</td></tr>",d->confidence,
                d->hijackable?"<span class='pill p-high'>HIJACK RISK</span>"
                :(d->missing?"missing":"—"));
        }
        sb_puts(out,"</table></div>");
    }
    if(p->is_managed&&(p->nasmref||p->npinvoke)){
        h2(out,".NET");
        sb_puts(out,"<div class=card>");
        if(p->nasmref){ sb_puts(out,"<b>AssemblyRef:</b><div class=zh>");
            for(size_t i=0;i<p->nasmref;i++){ if(i) sb_puts(out,", "); esc_html(out,p->asmrefs[i]); }
            sb_puts(out,"</div>"); }
        if(p->npinvoke){ sb_puts(out,"<b>P/Invoke:</b><div class=zh>");
            for(size_t i=0;i<p->npinvoke;i++){ if(i) sb_puts(out,", "); esc_html(out,p->pinvokes[i]); }
            sb_puts(out,"</div>"); }
        sb_puts(out,"</div>");
    }
    /* v1.3: entry disassembly */
    {
        dis_result *dr=pe_disasm_entry(p,24);
        if(dr&&dr->n){
            h2(out,"入口反汇编 / Entry disassembly");
            sb_puts(out,"<div class=card><table><tr><th>addr</th><th>instruction</th></tr>");
            for(size_t i=0;i<dr->n&&i<16;i++)
                sb_printf(out,"<tr><td>%016llx</td><td>%s</td></tr>",
                    (unsigned long long)dr->insns[i].addr,dr->insns[i].text);
            if(dr->n_call_targets){
                sb_puts(out,"</table><div style='margin-top:8px'><b>调用目标:</b> ");
                for(size_t i=0;i<dr->n_call_targets&&i<12;i++)
                    sb_printf(out,"<span class='pill p-info'>%s</span> ",dr->call_targets[i]);
                sb_puts(out,"</div>");
            } else sb_puts(out,"</table>");
            if(dr->stack_strings)
                sb_printf(out,"<div style='color:#e05555'>⚠ 栈字符串构造模式 ×%zu（FLOSS 类静态检出）</div>",dr->stack_strings);
            if(dr->api_hashing)
                sb_puts(out,"<div style='color:#e05555'>⚠ API 哈希解析循环模式（解密/反分析）</div>");
            sb_puts(out,"</div>");
            dis_result_free(dr);
        }
    }
    h2(out,"可视化 / Visualization");
    report_image_embed(p,out);
    h2(out,"指标 / Indicators");
    sb_puts(out,"<div class=card>");
    rowctx rctx={out,1};
    pe_indicators(p,emit_ind_row,&rctx);
    rules_scan(p,emit_rule_row,&rctx);
    sb_puts(out,"</div>");
    /* ATT&CK mapping table (capa-style aggregation) */
    {
        struct hitsref { const aecp_rule *h[64]; int n; } hr={0};
        rules_scan(p,collect_rule_into,&hr);
        int printed=0;
        for(int i=0;i<hr.n;i++){
            const aecp_rule *r=hr.h[i];
            if(!r->attck) continue;
            bool seen=false;
            for(int k=0;k<i;k++) if(hr.h[k]->attck&&!strcmp(hr.h[k]->attck,r->attck)) seen=true;
            if(seen) continue;
            if(!printed++){ h2(out,"ATT&CK 映射 / Mapping"); sb_puts(out,"<div class=card><table>"
                "<tr><th>technique</th><th>name</th><th>rules</th></tr>"); }
            sb_printf(out,"<tr><td>%s</td><td>%s</td><td>",r->attck,
                attck_name(r->attck)?attck_name(r->attck):"—");
            for(int k=0;k<hr.n;k++)
                if(hr.h[k]->attck&&!strcmp(hr.h[k]->attck,r->attck)) sb_printf(out,"%s ",hr.h[k]->id);
            sb_puts(out,"</td></tr>");
        }
        if(printed) sb_puts(out,"</table></div>");
    }
    /* signature hits */
    {
        int printed=0;
        h2(out,"字节签名 / Byte signatures");
        sb_puts(out,"<div class=card>");
        struct sigrow { sbuf *o; int *n; } sr={out,&printed};
        sigs_scan(p,emit_sig_row,&sr);
        if(!printed) sb_puts(out,"<span style='color:#8b96a3'>无已知签名命中</span>");
        sb_puts(out,"</div>");
    }
    sb_puts(out,
        "<div class=foot>⚠ 本报告由观测工具生成，非安全保证。AECP 不是沙箱：伴随运行 = 真实执行，"
        "未知样本请在隔离环境运行。<br>This report is generated by an analysis tool; it is not a "
        "security guarantee. AECP is not a sandbox: companion-run means real execution — "
        "run unknown samples in an isolated environment.</div>");
    sb_puts(out,"</div></body></html>");
}
