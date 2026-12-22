/* rules.c — built-in rule set (yara_lite surface as C data) */
#include "rules.h"
#include <string.h>
#include <stdlib.h>

static const aecp_rule RULES[]={
/* ---- packers ---- */
{.id="PACK-UPX",.ns="packer",.attck="T1027.002",.sev=3,.zh="UPX 加壳特征",.en="UPX packed signature",
 .section_name="UPX0",.import_fn="LoadLibraryA",.max_imports=7},
{.id="PACK-UPX-MAGIC",.ns="packer",.sev=3,.zh="UPX! magic 命中",.en="UPX! magic found",
 .byte_magic="UPX!"},
{.id="PACK-ENTROPY",.ns="packer",.sev=2,.zh="高熵压缩节",.en="high-entropy compressed section",
 .min_entropy=7.4,.min_filesize=0x400},
{.id="PACK-THEMIDA",.ns="packer",.attck="T1027.002",.sev=3,.zh="Themida/WinLicense 节名",.en="Themida section name",
 .section_name=".themida"},
{.id="PACK-VMPROTECT",.ns="packer",.attck="T1027.002",.sev=3,.zh="VMProtect 节名",.en="VMProtect section name",
 .section_name=".vmp0"},
{.id="PACK-ASP",.ns="packer",.sev=3,.zh="ASPack 节名",.en="ASPack section name",
 .section_name=".aspack"},
{.id="PACK-MPRESS",.ns="packer",.sev=3,.zh="MPRESS 节名",.en="MPRESS section name",
 .section_name=".mpress"},
{.id="PACK-ENTRY-LAST",.ns="packer",.sev=2,.zh="入口点在末节(壳形态)",.en="entry in last section",
 .entry_last_sec=1},
/* ---- layout / behaviors ---- */
{.id="STR-DOWNLOAD",.ns="communication",.sev=2,.zh="包含下载 URL 字符串",.en="download URL string present",
 .any_string="http"},
{.id="STR-CMD",.ns="execution",.attck="T1059.003",.sev=2,.zh="包含 cmd 调用字符串",.en="cmd invocation string",
 .any_string="cmd.exe"},
{.id="STR-POWERSHELL",.ns="execution",.attck="T1059.001",.sev=3,.zh="包含 powershell 字符串",.en="powershell string",
 .any_string="powershell"},
{.id="STR-KEYLOG-MUTEX",.ns="collection",.attck="T1071",.sev=2,.zh="Global 互斥体名(实例锁)",.en="Global\\ mutex name",
 .any_string="Global\\\\"},
{.id="API-CRT",.ns="injection",.attck="T1055",.sev=2,.zh="远程线程创建 API",.en="CreateRemoteThread API import",
 .import_fn="CreateRemoteThread"},
{.id="API-WPM",.ns="injection",.attck="T1055",.sev=3,.zh="跨进程写内存 API",.en="WriteProcessMemory API import",
 .import_fn="WriteProcessMemory"},
{.id="API-KEYBOARD-HOOK",.ns="collection",.attck="T1056.001",.sev=3,.zh="键盘钩子 API",.en="SetWindowsHookEx import",
 .import_fn="SetWindowsHookEx"},
{.id="API-DEBUGGER",.ns="anti-analysis",.attck="T1622",.sev=1,.zh="反调试 API 组",.en="IsDebuggerPresent import",
 .import_fn="IsDebuggerPresent"},
{.id="API-SERVICE",.ns="persistence",.attck="T1543.003",.sev=1,.zh="服务创建 API",.en="CreateService API import",
 .import_fn="CreateServiceW"},
{.id="API-SCHTASKS",.ns="persistence",.attck="T1053.005",.sev=2,.zh="计划任务命令",.en="schtasks command string",
 .any_string="schtasks"},
{.id="STR-REG-AUTORUN",.ns="persistence",.attck="T1060",.sev=2,.zh="自启动注册表键",.en="autorun registry string",
 .any_string="CurrentVersion\\\\Run"},
{.id="STR-TEMP-DROP",.ns="host-interaction",.sev=1,.zh="TEMP 目录落盘字符串",.en="TEMP drop path",
 .any_string="\\TEMP\\"},
{.id="NET-WINSOCK",.ns="communication",.sev=1,.zh="Winsock 网络栈导入",.en="Winsock networking import",
 .import_fn="WSAStartup"},
{.id="NET-CURL-URL",.ns="communication",.attck="T1105",.sev=1,.zh="URLDownloadToFile 导入",.en="URLDownloadToFile import",
 .import_fn="URLDownloadToFileA"},
/* ---- dotnet ---- */
{.id="NET-ASSEMBLY",.ns="n/a",.sev=0,.zh=".NET 托管程序",.en="managed .NET assembly",
 .is_managed=1},
/* v1.2 extended capability rules */
/* ---- v1.2 extended capability rules (capa-style, ATT&CK inline) ---- */
{.id="IMP-CREATEPROCESS",.sev=1,.zh="可创建进程",.en="CreateProcess API import",
 .ns="execution",.attck="T1106",.import_fn="CreateProcessA"},
{.id="IMP-CREATEPROCESS-W",.sev=1,.zh="可创建进程(W)",.en="CreateProcessW API import",
 .ns="execution",.attck="T1106",.import_fn="CreateProcessW"},
{.id="IMP-SHELLEXEC",.sev=2,.zh="可执行任意程序",.en="ShellExecute API import",
 .ns="execution",.attck="T1204.002",.import_fn="ShellExecuteA"},
{.id="IMP-WINEXEC",.sev=2,.zh="可执行程序(旧 API)",.en="WinExec API import",
 .ns="execution",.attck="T1106",.import_fn="WinExec"},
{.id="IMP-VIRTALLOC",.sev=2,.zh="可分配可执行内存",.en="VirtualAlloc/VirtualProtect API import",
 .ns="injection",.attck="T1055",.import_fn="VirtualAlloc"},
{.id="IMP-LOADEXE",.sev=1,.zh="可自身注入",.en="LoadLibrary API import",
 .ns="host-interaction",.import_fn="LoadLibraryA"},
{.id="IMP-REGSET",.sev=2,.zh="可写注册表",.en="RegSetValue API import",
 .ns="host-interaction",.import_fn="RegSetValueExA"},
{.id="IMP-REGCREATE",.sev=1,.zh="可建注册表键",.en="RegCreateKey API import",
 .ns="persistence",.attck="T1112",.import_fn="RegCreateKeyA"},
{.id="IMP-FILEWRITE",.sev=0,.zh="可写文件",.en="WriteFile API import",
 .ns="host-interaction",.import_fn="WriteFile"},
{.id="IMP-DELETEFILE",.sev=1,.zh="可删文件",.en="DeleteFile API import",
 .ns="host-interaction",.attck="T1070.004",.import_fn="DeleteFileA"},
{.id="IMP-MOVEFILE",.sev=1,.zh="可移动文件",.en="MoveFile API import",
 .ns="host-interaction",.import_fn="MoveFileA"},
{.id="IMP-SETFILETIME",.sev=3,.zh="可伪造时间戳",.en="SetFileTime API import (timestomping)",
 .ns="anti-analysis",.attck="T1070.006",.import_fn="SetFileTime"},
{.id="IMP-GETPROCADDR",.sev=1,.zh="动态解析 API",.en="GetProcAddress import",
 .ns="anti-analysis",.import_fn="GetProcAddress"},
{.id="IMP-GETCOMPUTER",.sev=1,.zh="可收集主机名",.en="GetComputerName API import",
 .ns="collection",.attck="T1082",.import_fn="GetComputerNameA"},
{.id="IMP-GETUSERNAME",.sev=1,.zh="可收集用户名",.en="GetUserName API import",
 .ns="collection",.attck="T1033",.import_fn="GetUserNameA"},
{.id="IMP-ISDBG",.sev=1,.zh="反调试 API",.en="IsDebuggerPresent import",
 .ns="anti-analysis",.attck="T1622",.import_fn="IsDebuggerPresent"},
{.id="IMP-CHECKDBG",.sev=2,.zh="反调试(远程)",.en="CheckRemoteDebuggerPresent import",
 .ns="anti-analysis",.attck="T1622",.import_fn="CheckRemoteDebuggerPresent"},
{.id="IMP-OPENPROC",.sev=2,.zh="可打开进程",.en="OpenProcess API import",
 .ns="injection",.attck="T1055",.import_fn="OpenProcess"},
{.id="IMP-READPROC",.sev=2,.zh="可读进程内存",.en="ReadProcessMemory API import",
 .ns="injection",.attck="T1055",.import_fn="ReadProcessMemory"},
{.id="IMP-VIRTPROT",.sev=2,.zh="可改内存保护",.en="VirtualProtect API import",
 .ns="injection",.attck="T1055",.import_fn="VirtualProtect"},
{.id="IMP-SETWINDOWSHK",.sev=3,.zh="可设全局钩子",.en="SetWindowsHookEx import",
 .ns="collection",.attck="T1056.001",.import_fn="SetWindowsHookExA"},
{.id="IMP-GETKEYSTATE",.sev=2,.zh="可读按键状态",.en="GetAsyncKeyState import",
 .ns="collection",.attck="T1056.001",.import_fn="GetAsyncKeyState"},
{.id="IMP-INTERNET",.sev=1,.zh="WinINET 网络栈",.en="InternetOpenA import",
 .ns="communication",.attck="T1071",.import_fn="InternetOpenA"},
{.id="IMP-SEND",.sev=1,.zh="可发送数据",.en="send API import",
 .ns="communication",.attck="T1071",.import_fn="send"},
{.id="IMP-RECV",.sev=1,.zh="可接收数据",.en="recv API import",
 .ns="communication",.attck="T1071",.import_fn="recv"},
{.id="STR-SVCHOST",.sev=2,.zh="伪装系统进程名字符串",.en="svchost masquerade string",
 .ns="defense-evasion",.attck="T1036.005",.any_string="svchost"},
{.id="STR-TEMPDIR",.sev=1,.zh="临时目录字符串",.en="TEMP dir string",
 .ns="host-interaction",.any_string="%TEMP%"},
{.id="STR-APPDATA",.sev=1,.zh="AppData 字符串",.en="AppData string",
 .ns="host-interaction",.any_string="AppData"},
{.id="STR-PREFETCH",.sev=2,.zh="清除预取字符串",.en="prefetch-clear string",
 .ns="defense-evasion",.attck="T1070.004",.any_string="prefetch"},
{.id="STR-VOLUME-SERIAL",.sev=2,.zh="读卷序列号字符串",.en="volume serial string",
 .ns="host-interaction",.attck="T112",.any_string="VolumeSerial"},
};



/* ATT&CK names (MITRE ATT&CK Enterprise; static subset for matched techniques) */
static const struct { const char *id, *name; } ATTK_NAMES[]={
{"T1027.002","Software Packing"},
{"T1055","Process Injection"},
{"T1059.001","Command and Scripting Interpreter: PowerShell"},
{"T1059.003","Command and Scripting Interpreter: Windows Command Shell"},
{"T1053.005","Scheduled Task/Job: Scheduled Task"},
{"T1056.001","Impair Process Memory: Input Capture: Keylogging"},
{"T1060","Registry Run Keys / Startup Folder"},
{"T1071","Application Layer Protocol"},
{"T1105","Ingress Tool Transfer"},
{"T1543.003","Create or Modify System Process: Windows Service"},
{"T1622","Debugger Evasion"},
{"T1106","Native API"},
{"T1112","Modify Registry"},
{"T1033","System Owner/User Discovery"},
{"T1082","System Information Discovery"},
{"T1204.002","User Execution: Malicious File"},
{"T1070.004","Indicator Removal: File Deletion"},
{"T1070.006","Indicator Removal: Timestomp"},
{"T1036.005","Masquerading: Match Legitimate Name or Location"},
{"T112","Video Capture"},
};
const char *attck_name(const char *technique_id){
    for(size_t i=0;i<sizeof ATTK_NAMES/sizeof*ATTK_NAMES;i++)
        if(!strcmp(ATTK_NAMES[i].id,technique_id)) return ATTK_NAMES[i].name;
    return NULL;
}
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
