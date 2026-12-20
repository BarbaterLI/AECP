/* aecp-gui/main.c — pure Win32 GUI minimal set (v1.0):
 * tabs + owner-data ListView + dark mode (DWMWA=20 probe chain) + Session panel
 * with AUD-01 risk acknowledgment & high-risk gray-out. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shlwapi.h>
#include <commdlg.h>
#include "../libaecp/util/util.h"
#include "../libaecp/pe/pe.h"
#include "../libaecp/depend/depend.h"
#include "../libaecp/report/report.h"
#include <stdio.h>
#pragma GCC diagnostic ignored "-Wcast-function-type"
#include <stdlib.h>
#include <string.h>


#define WC_MAIN L"AECPMainWindow"
static HINSTANCE g_hinst;
static HWND g_tab, g_page_over, g_page_tl, g_page_sess;
static HWND g_edit_file, g_btn_browse, g_btn_run, g_chk_ack, g_lbl_result;
static HWND g_list;
static pe_obj *g_pe;
static dep_graph *g_dg;
static report_ctx g_rc;
static int g_rows;
static char *g_rows_data[64]; static int g_rows_sev[64];

/* ---- dark mode (research T1: DWMWA_USE_IMMERSIVE_DARK_MODE=20, probe 20->19) ---- */
static void dark_window(HWND h){
    BOOL dark=TRUE;
    if(DwmSetWindowAttribute((HWND)h,20,&dark,sizeof dark)!=S_OK){
        DwmSetWindowAttribute((HWND)h,19,&dark,sizeof dark); /* pre-18985 fallback */
    }
}
static void dark_app(void){
    /* uxtheme ordinals: SetPreferredAppMode=135 (AllowDark=1), AllowDarkModeForWindow=133 */
    HMODULE ux=LoadLibraryW(L"uxtheme.dll");
    if(ux){
        typedef int (WINAPI*pfn_t)(int);
        typedef BOOL (WINAPI*pfnw_t)(HWND);
        pfn_t spa=(pfn_t)GetProcAddress(ux,(LPCSTR)135);
        if(spa) spa(1);
        pfnw_t adw=(pfnw_t)GetProcAddress(ux,(LPCSTR)133);
        if(adw){ /* apply to top-level windows on demand */ }
    }
}
/* ---- browse & check ---- */
static void collect_cb(const char *id,int sev,const char *zh,const char *en,void *ctx){
    (void)en;(void)ctx;(void)sev;
    if(g_rows<64){
        free(g_rows_data[g_rows]);
        g_rows_data[g_rows]=strdup(id);
        g_rows_sev[g_rows]=sev;
        g_rows++;
    }
    (void)zh;
}
static void do_check(void){
    char path[1024]={0};
    GetWindowTextA(g_edit_file,path,sizeof path);
    if(!path[0]) return;
    pe_free(g_pe); g_pe=NULL; dep_graph_free(g_dg); g_dg=NULL;
    g_pe=pe_load(path);
    if(!g_pe||!g_pe->secs){
        SetWindowTextA(g_lbl_result,"无法读取或非 PE 文件");
        return;
    }
    pe_parse_all(g_pe);
    dep_ctx *c=dep_ctx_new(path);
    g_dg=dep_build(g_pe,c,3);
    dep_ctx_free(c);
    g_rc=(report_ctx){g_pe,g_dg,{NULL,NULL,-1},true};
    int score=report_risk_score(&g_rc);
    char msg[512];
    snprintf(msg,sizeof msg,"风险分: %d/100  %s",score,
        score>=60?"（高风险：请勿在宿主机伴随运行）":"");
    SetWindowTextA(g_lbl_result,msg);
    EnableWindow(g_btn_run,score<60&&SendMessageW(g_chk_ack,BM_GETCHECK,0,0)==BST_CHECKED);
    /* fill list */
    g_rows=0;
    for(int i=0;i<64;i++){ free(g_rows_data[i]); g_rows_data[i]=NULL; }
    pe_indicators(g_pe,collect_cb,NULL);
    SetWindowTextA(g_lbl_result,msg);
    ListView_SetItemCount(g_list,g_rows);
}

static void on_size(HWND h,WPARAM wp,LPARAM lp){ (void)h;(void)wp;
    WORD w=LOWORD(lp),h2=HIWORD(lp);
    MoveWindow(g_tab,8,8,w-16,30,TRUE);
    int top=44;
    int ph=h2-top-12;
    MoveWindow(g_page_over,8,top,w-16,ph,TRUE);
    MoveWindow(g_page_tl,8,top,w-16,ph,TRUE);
    MoveWindow(g_page_sess,8,top,w-16,ph,TRUE);
}

static wchar_t *utf(const char *s);
static HWND mklabel(HWND parent,const char *txt,int x,int y,int w){
    HWND h=CreateWindowExW(0,L"STATIC",utf(txt),WS_VISIBLE|WS_CHILD,x,y,w,20,parent,0,g_hinst,0);
    return h;
}
static wchar_t *utf(const char *s){ return u8_to_u16(s,NULL); }

static LRESULT CALLBACK wnd_proc(HWND h,UINT m,WPARAM wp,LPARAM lp){
    switch(m){
    case WM_CREATE:{
        g_tab=CreateWindowExW(0,WC_TABCONTROLW,L"",WS_VISIBLE|WS_CHILD|TCS_TABS,
            8,8,600,30,h,(HMENU)100,g_hinst,0);
        TCITEMW ti={0}; ti.mask=TCIF_TEXT;
        const wchar_t *tabs[]={L"概览",L"指标",L"会话"};
        for(int i=0;i<3;i++){ ti.pszText=(wchar_t*)tabs[i];
            SendMessageW(g_tab,TCM_INSERTITEMW,i,(LPARAM)&ti); }
        /* page 1: overview statics */
        g_page_over=CreateWindowExW(0,L"STATIC",utf("静态体检：选择文件并运行检查"),
            WS_VISIBLE|WS_CHILD|SS_LEFT,8,44,600,300,h,0,g_hinst,0);
        /* page 2: indicator list (owner-data) */
        g_page_tl=CreateWindowExW(0,L"STATIC",L"",WS_CHILD,8,44,600,300,h,0,g_hinst,0);
        g_list=CreateWindowExW(0,WC_LISTVIEWW,L"",WS_CHILD|LVS_REPORT|LVS_OWNERDATA
            |LVS_SHOWSELALWAYS|WS_BORDER,0,0,596,296,g_page_tl,(HMENU)200,g_hinst,0);
        LVCOLUMNW col={0};
        col.mask=LVCF_TEXT|LVCF_WIDTH;
        col.pszText=(wchar_t*)utf("指标"); col.cx=140;
        SendMessageW(g_list,LVM_INSERTCOLUMNW,0,(LPARAM)&col);
        col.pszText=(wchar_t*)utf("级别"); col.cx=70;
        SendMessageW(g_list,LVM_INSERTCOLUMNW,1,(LPARAM)&col);
        /* page 3: session */
        g_page_sess=CreateWindowExW(0,L"STATIC",L"",WS_CHILD,8,44,600,300,h,0,g_hinst,0);
        mklabel(g_page_sess,"目标程序:",8,10,60);
        g_edit_file=CreateWindowExW(WS_EX_CLIENTEDGE,L"EDIT",L"",
            WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,70,8,380,24,g_page_sess,0,g_hinst,0);
        g_btn_browse=CreateWindowExW(0,L"BUTTON",utf("浏览…"),WS_CHILD|WS_VISIBLE,
            460,8,80,24,g_page_sess,(HMENU)300,g_hinst,0);
        g_btn_run=CreateWindowExW(0,L"BUTTON",utf("生成体检报告"),WS_CHILD|WS_VISIBLE|WS_DISABLED,
            70,60,160,28,g_page_sess,(HMENU)301,g_hinst,0);
        g_chk_ack=CreateWindowExW(0,L"BUTTON",
            utf("我理解该程序将真实执行并产生真实副作用"),
            WS_CHILD|WS_VISIBLE|BS_AUTOCHECKBOX,70,100,440,24,g_page_sess,(HMENU)302,g_hinst,0);
        g_lbl_result=mklabel(g_page_sess,"",8,140,560);
        dark_window(h); dark_app();
        return 0;
    }
    case WM_NOTIFY:{
        NMHDR *nm=(NMHDR*)lp;
        if(nm->idFrom==100&&nm->code==TCN_SELCHANGE){
            int sel=SendMessageW(g_tab,TCM_GETCURSEL,0,0);
            ShowWindow(g_page_over,sel==0?SW_SHOW:SW_HIDE);
            ShowWindow(g_page_tl,sel==1?SW_SHOW:SW_HIDE);
            ShowWindow(g_page_sess,sel==2?SW_SHOW:SW_HIDE);
        }
        if(nm->idFrom==200&&nm->code==LVN_GETDISPINFO){
            NMLVDISPINFOW *di=(NMLVDISPINFOW*)lp;
            int row=di->item.iItem;
            if(row<g_rows){
                if(di->item.iSubItem==0) wcsncpy(di->item.pszText,utf(g_rows_data[row]?: "?"),
                    di->item.cchTextMax-1);
                else { wchar_t w[16]; swprintf(w,16,L"%d",g_rows_sev[row]);
                    wcsncpy(di->item.pszText,w,di->item.cchTextMax-1); }
            }
        }
        return 0;
    }
    case WM_SIZE: on_size(h,wp,lp); return 0;
    case WM_COMMAND:{
        int id=LOWORD(wp);
        if(id==300){ /* browse */
            OPENFILENAMEW of={0}; wchar_t file[MAX_PATH]={0};
            of.lStructSize=sizeof of; of.hwndOwner=h;
            of.lpstrFilter=L"可执行文件\0*.exe;*.dll\0所有文件\0*.*\0";
            of.lpstrFile=file; of.nMaxFile=MAX_PATH;
            if(GetOpenFileNameW(&of)){
                SetWindowTextW(g_edit_file,file);
                EnableWindow(g_btn_run,SendMessageW(g_chk_ack,BM_GETCHECK,0,0)==BST_CHECKED);
            }
        }
        if(id==301) do_check();
        if(id==302){
            BOOL on=SendMessageW(g_chk_ack,BM_GETCHECK,0,0)==BST_CHECKED;
            EnableWindow(g_btn_run,on&&TRUE);
        }
        return 0;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h,m,wp,lp);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE prev, PWSTR cmdl, int show){
    (void)prev;(void)cmdl;
    g_hinst=hi;
    INITCOMMONCONTROLSEX ic={sizeof ic,ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&ic);
    WNDCLASSW wc={0};
    wc.lpfnWndProc=wnd_proc;
    wc.hInstance=hi;
    wc.hCursor=LoadCursorW(NULL,IDC_ARROW);
    wc.hbrBackground=CreateSolidBrush(RGB(0x11,0x14,0x18));
    wc.lpszClassName=WC_MAIN;
    RegisterClassW(&wc);
    HWND h=CreateWindowExW(0,WC_MAIN,L"AECP — 程序行为分析器",
        WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,640,420,
        NULL,NULL,hi,NULL);
    dark_window(h);
    ShowWindow(h,show);
    MSG m;
    while(GetMessageW(&m,NULL,0,0)>0){ TranslateMessage(&m); DispatchMessageW(&m); }
    return 0;
}
