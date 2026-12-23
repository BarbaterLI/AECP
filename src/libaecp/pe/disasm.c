/* disasm.c — Capstone-backed entry disasm + FLOSS-lite stack-string detection */
#include "disasm.h"
#include <capstone/capstone.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static uint32_t rd32_local(const unsigned char *p);

dis_result *pe_disasm_entry(const pe_obj *p, size_t max_insn){
    if(!p->secs||!p->ep_rva) return NULL;
    uint32_t off=pe_rva_to_off(p,p->ep_rva);
    if(off==UINT32_MAX||off>=p->size) return NULL;
    size_t avail=p->size-off;
    if(avail>512) avail=512;
    csh h;
    if(cs_open(CS_ARCH_X86, p->plus?CS_MODE_64:CS_MODE_32, &h)!=CS_ERR_OK) return NULL;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *ci;
    size_t n=cs_disasm(h,p->data+off,avail,(uint64_t)p->image_base64+p->ep_rva,0,&ci);
    dis_result *d=calloc(1,sizeof*d);
    d->insns=calloc(n?n:1,sizeof(dis_insn));
    size_t keep=n<max_insn?n:max_insn;
    for(size_t i=0;i<keep;i++){
        { char buf[192]; snprintf(buf,sizeof buf,"%s %s",ci[i].mnemonic,ci[i].op_str);
        size_t bl=strlen(buf); if(bl>95) bl=95;
        memcpy(d->insns[i].text,buf,bl); d->insns[i].text[bl]=0; }
        d->insns[i].addr=ci[i].address;
        d->insns[i].size=ci[i].size>16?16:ci[i].size;
        memcpy(d->insns[i].bytes,ci[i].bytes,d->insns[i].size);
    }
    d->n=keep;
    /* call-target scan: call/jmp [rip+X] or call reg — resolve rip-relative to IAT entry */
    for(size_t i=0;i<keep&&d->n_call_targets<64;i++){
        cs_insn *in=&ci[i];
        if(in->id!=X86_INS_CALL&&in->id!=X86_INS_JMP) continue;
        cs_x86 *x=&in->detail->x86;
        for(size_t k=0;k<x->op_count;k++){
            cs_x86_op *op=&x->operands[k];
            if(op->type==X86_OP_MEM&&op->mem.base==X86_REG_RIP){
                uint64_t target=in->address+in->size+op->mem.disp;
                /* IAT slot VA -> import fn name lookup */
                for(size_t dll=0;dll<p->nimp;dll++){
                    /* FT array rva per descriptor: reconstruct thunk slot addresses */
                    uint32_t ft=p->dirs[1].rva;
                    (void)ft;
                    /* simpler: match target within [iat region approx] via table scan
                       of each descriptor's FT slots */
                    size_t a=0;
                    uint32_t dirrva=p->dirs[1].rva;
                    for(unsigned q=0;q<512;q++){
                        const unsigned char *e=pe_rptr(p,dirrva+q*20,20,&a);
                        if(!e||a<20) break;
                        uint32_t ftv=rd32_local(e), namev=rd32_local(e+12);
                        if(!ftv&&!namev) break;
                        size_t t=0;
                        for(unsigned ti=0;ti<8192;ti++){
                            size_t el=p->plus?8:4;
                            const unsigned char *tv=pe_rptr(p,ftv+ti*el,el,&t);
                            if(!tv||t<el) break;
                            uint64_t v=p->plus?(*(uint64_t*)tv):rd32_local(tv);
                            if(!v) break;
                            uint64_t slotva=(uint64_t)p->image_base64+ftv+ti*el;
                            if(slotva==target){
                                /* name via OFT/IBN */
                                uint32_t nmrva=(uint32_t)v;
                                const unsigned char *iby=pe_rptr(p,nmrva,2+64,NULL);
                                if(iby&&!(p->plus?(v>>63):0)){
                                    char nm[64]={0};
                                    memcpy(nm,iby+2,62);
                                    d->call_targets[d->n_call_targets++]=strdup(nm);
                                }
                                goto next_insn;
                            }
                        }
                    }
                }
            }
        }
        next_insn:;
    }
    /* stack-string + api-hashing detection */
    pe_stackstring_scan(p,d,keep);
    cs_free(ci,n);
    cs_close(&h);
    return d;
}

static uint32_t rd32_local(const unsigned char *p){ return p[0]|p[1]<<8|p[2]<<16|(uint32_t)p[3]<<24; }

void pe_stackstring_scan(const pe_obj *p, dis_result *d, size_t window){
    (void)p;
    size_t mov_imm64=0, push_imm=0, printable_movabs=0, seq_strings=0;
    size_t xor_count=0, cmp_count=0;
    for(size_t i=0;i<window&&i<d->n;i++){
        const char *t=d->insns[i].text;
        if(!strncmp(t,"movabs",6)){
            mov_imm64++;
            /* printable 64-bit immediate = stack string material */
            const char *z=strchr(t,'0');
            unsigned long long v=z?strtoull(z,NULL,16):0;
            if(v>=0x2020202020202020ULL&&v<=0x7f7f7f7f7f7f7f7fULL) printable_movabs++;
        }
        if(!strncmp(t,"push 0x",7)){
            unsigned long v=strtoul(t+6,NULL,16);
            if(v>=0x20202020&&v<=0x7f7f7f7f) push_imm++;
        }
        if(!strncmp(t,"xor",3)) xor_count++;
        if(!strncmp(t,"cmp",3)) cmp_count++;
    }
    /* heuristic: any printable movabs, or >=3 ascii pushes = stack strings */
    if(printable_movabs>=1||push_imm>=3) seq_strings=printable_movabs+push_imm;
    d->stack_strings=seq_strings;
    d->api_hashing=xor_count>=2&&cmp_count>=1;   /* decode loop shape */
}

void dis_result_free(dis_result *d){
    if(!d) return;
    free(d->insns);
    for(size_t i=0;i<d->n_call_targets;i++) free(d->call_targets[i]);
    free(d);
}
