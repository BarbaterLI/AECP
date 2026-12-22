#include <libaecp/pe/pe.h>
#include <libaecp/pe/disasm.h>
#include <stdio.h>
int main(int argc,char**argv){
    pe_obj *p=pe_load(argv[1]);
    pe_parse_all(p);
    printf("ep_rva=%u nsec=%d\n",p->ep_rva,p->nsec);
    dis_result *d=pe_disasm_entry(p,24);
    if(!d){ printf("disasm NULL\n"); return 1; }
    printf("n=%zu\n",d->n);
    for(size_t i=0;i<d->n;i++) printf("  %016llx %s\n",(unsigned long long)d->insns[i].addr,d->insns[i].text);
    dis_result_free(d); pe_free(p);
    return 0;
}
