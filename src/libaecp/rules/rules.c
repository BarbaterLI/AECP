/* rules.c — built-in rule set (yara_lite surface as C data) */
#include "rules.h"
#include <string.h>
#include <stdlib.h>

static const aecp_rule RULES[]={
/* ---- packers ---- */
{.id="PACK-UPX",.sev=3,.zh="UPX 加壳特征",.en="UPX packed signature",
 .section_name="UPX0",.import_fn="LoadLibraryA",.max_imports=7},
{.id="PACK-UPX-MAGIC",.sev=3,.zh="UPX! magic 命中",.en="UPX! magic found",
 .byte_magic="UPX!"},
{.id="PACK-ENTROPY",.sev=2,.zh="高熵压缩节",.en="high-entropy compressed section",
 .min_entropy=7.4,.min_filesize=0x400},
{.id="PACK-THEMIDA",.sev=3,.zh="Themida/WinLicense 节名",.en="Themida section name",
 .section_name=".themida"},
{.id="PACK-VMPROTECT",.sev=3,.zh="VMProtect 节名",.en="VMProtect section name",
 .section_name=".vmp0"},
{.id="PACK-ASP",.sev=3,.zh="ASPack 节名",.en="ASPack section name",
 .section_name=".aspack"},
{.id="PACK-MPRESS",.sev=3,.zh="MPRESS 节名",.en="MPRESS section name",
 .section_name=".mpress"},
{.id="PACK-ENTRY-LAST",.sev=2,.zh="入口点在末节(壳形态)",.en="entry in last section",
 .entry_last_sec=1},
/* ---- layout / behaviors ---- */
{.id="STR-DOWNLOAD",.sev=2,.zh="包含下载 URL 字符串",.en="download URL string present",
 .any_string="http"},
{.id="STR-CMD",.sev=2,.zh="包含 cmd 调用字符串",.en="cmd invocation string",
 .any_string="cmd.exe"},
{.id="STR-POWERSHELL",.sev=3,.zh="包含 powershell 字符串",.en="powershell string",
 .any_string="powershell"},
{.id="STR-KEYLOG-MUTEX",.sev=2,.zh="Global 互斥体名(实例锁)",.en="Global\\ mutex name",
 .any_string="Global\\\\"},
{.id="API-CRT",.sev=2,.zh="远程线程创建 API",.en="CreateRemoteThread API import",
 .import_fn="CreateRemoteThread"},
{.id="API-WPM",.sev=3,.zh="跨进程写内存 API",.en="WriteProcessMemory API import",
 .import_fn="WriteProcessMemory"},
{.id="API-KEYBOARD-HOOK",.sev=3,.zh="键盘钩子 API",.en="SetWindowsHookEx import",
 .import_fn="SetWindowsHookEx"},
{.id="API-DEBUGGER",.sev=1,.zh="反调试 API 组",.en="IsDebuggerPresent import",
 .import_fn="IsDebuggerPresent"},
{.id="API-SERVICE",.sev=1,.zh="服务创建 API",.en="CreateService API import",
 .import_fn="CreateServiceW"},
{.id="API-SCHTASKS",.sev=2,.zh="计划任务命令",.en="schtasks command string",
 .any_string="schtasks"},
{.id="STR-REG-AUTORUN",.sev=2,.zh="自启动注册表键",.en="autorun registry string",
 .any_string="CurrentVersion\\\\Run"},
{.id="STR-TEMP-DROP",.sev=1,.zh="TEMP 目录落盘字符串",.en="TEMP drop path",
 .any_string="\\TEMP\\"},
{.id="NET-WINSOCK",.sev=1,.zh="Winsock 网络栈导入",.en="Winsock networking import",
 .import_fn="WSAStartup"},
{.id="NET-CURL-URL",.sev=1,.zh="URLDownloadToFile 导入",.en="URLDownloadToFile import",
 .import_fn="URLDownloadToFileA"},
/* ---- dotnet ---- */
{.id="NET-ASSEMBLY",.sev=0,.zh=".NET 托管程序",.en="managed .NET assembly",
 .is_managed=1},
};

static bool import_has(const pe_obj *p, const char *fn){
    for(size_t i=0;i<p->nimp;i++)
        for(size_t j=0;j<p->imports[i].nf;j++){
            const char *n=p->imports[i].fns[j].name;
            if(n&&!strcmp(n,fn)) return true;
        }
    return false;
}
static bool string_has(const pe_obj *p, const char *s){
    for(size_t i=0;i<p->nstr;i++){
        const char *x=p->strings[i].s;
        if(aecp_strcasestr(x,s)) return true;
    }
    return false;
}
int rules_scan(const pe_obj *p, void (*hit)(const aecp_rule *r,void *ctx), void *ctx){
    int n=0;
    size_t total_imports=0;
    for(size_t i=0;i<p->nimp;i++) total_imports+=p->imports[i].nf;
    bool entry_last=false;
    if(p->nsec>1){
        const pe_section *last=&p->secs[p->nsec-1];
        entry_last = p->ep_rva>=last->vaddr && p->ep_rva<last->vaddr+(last->vsize?last->vsize:1);
    }
    for(size_t r=0;r<sizeof RULES/sizeof*RULES;r++){
        const aecp_rule *k=&RULES[r];
        bool ok=true;
        if(k->section_name){
            ok=false;
            for(int i=0;i<p->nsec;i++)
                if(!strncmp(p->secs[i].name,k->section_name,8)){ ok=true; break; }
        }
        if(ok&&k->min_entropy>0){
            ok=false;
            for(int i=0;i<p->nsec;i++)
                if(p->secs[i].entropy>=k->min_entropy){ ok=true; break; }
        }
        if(ok&&k->entry_last_sec)  ok=entry_last;
        if(ok&&k->max_imports)    ok=total_imports<=(size_t)k->max_imports;
        if(ok&&k->import_fn)      ok=import_has(p,k->import_fn);
        if(ok&&k->any_string)     ok=string_has(p,k->any_string);
        if(ok&&k->byte_magic)     ok=p->size>1024&&aecp_memmem(p->data,1024,k->byte_magic,strlen(k->byte_magic))!=NULL;
        if(ok&&k->is_managed)     ok=p->is_managed;
        if(ok&&k->min_filesize)   ok=(int64_t)p->size>=k->min_filesize;
        if(ok&&k->max_filesize)   ok=(int64_t)p->size<=k->max_filesize;
        if(ok){ hit(k,ctx); n++; }
    }
    return n;
}
