/* strings.c — string extraction + classification */
#include "pe.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <stdio.h>

static bool str_classify(const char *s, size_t n, uint8_t *cls){
    if(!aecp_strncasecmp(s,"http://",7)||!aecp_strncasecmp(s,"https://",8)||!aecp_strncasecmp(s,"ftp://",6)){ *cls=1; return true; }
    if(!aecp_strncasecmp(s,"HKEY_",5)||!aecp_strncasecmp(s,"SOFTWARE\\",9)||!aecp_strncasecmp(s,"HKLM",4)
        ||!aecp_strncasecmp(s,"HKCU",4)||!aecp_strncasecmp(s,"HKCR",4)){ *cls=2; return true; }
    if(!strncmp(s,"Global\\",7)||!strncmp(s,"Local\\",6)){ *cls=3; return true; }
    if(strstr(s,".pdb")||strstr(s,"\\AppData\\")||strstr(s,"\\Users\\")
        ||strstr(s,"\\TEMP\\")||strstr(s,"\\temp\\")||strstr(s,"\\Program Files")){ *cls=4; return true; }
    /* suspicious keywords */
    static const char *kw[]={"VirtualAlloc","WriteProcessMemory","CreateRemoteThread",
        "LoadLibrary","GetProcAddress","SetWindowsHookEx","WinExec","ShellExecute",
        "URLDownloadToFile","InternetOpen","WSAStartup","socket","connect",
        "cmd.exe","powershell","CreateService","StartService","RegSet","BitBlt","keylog",
        "cmd /c","rundll32","regsvr32","schtasks","at ","vssadmin","bcdedit",
        "IsDebuggerPresent","CheckRemoteDebuggerPresent","OutputDebugString","NtQueryInformation"};
    for(size_t k=0;k<sizeof kw/sizeof*kw;k++)
        if(aecp_strcasestr(s,kw[k])){ *cls=5; return true; }
    (void)n;
    return false;
}

void pe_parse_strings(pe_obj *p){
    size_t cap=1024;
    p->strings=malloc(cap*sizeof(pe_string));
    const unsigned char *d=p->data; size_t n=p->size;
    size_t i=0;
    while(i<n&&p->nstr<PE_MAXSTRINGS){
        unsigned char c=d[i];
        if(c>=0x20&&c<0x7F){
            size_t j=i+1, run=1;
            while(j<n&&d[j]>=0x20&&d[j]<0x7F&&run<2048){ j++; run++; }
            if(run>=6){
                char *s=aecp_strndup((const char*)d+i,run);
                uint8_t cls=0;
                str_classify(s,run,&cls);
                if(p->nstr>=cap){ cap*=2; p->strings=realloc(p->strings,cap*sizeof(pe_string)); }
                p->strings[p->nstr++]=(pe_string){s,cls,false};
                i=j; continue;
            }
            i=j; continue;
        }
        /* UTF-16LE run: printable ascii + zero */
        if(i+1<n&&c>=0x20&&c<0x7F&&d[i+1]==0){
            size_t j=i+2; size_t chars=1;
            while(j+1<n&&d[j]>=0x20&&d[j]<0x7F&&d[j+1]==0&&chars<2048){ j+=2; chars++; }
            if(chars>=6){
                char *s=u16_to_u8((const uint16_t*)(d+i),chars);
                if(s){ uint8_t cls=0; str_classify(s,chars,&cls);
                    if(p->nstr>=cap){ cap*=2; p->strings=realloc(p->strings,cap*sizeof(pe_string)); }
                    p->strings[p->nstr++]=(pe_string){s,cls,true}; }
                i=j; continue;
            }
        }
        i++;
    }
}
