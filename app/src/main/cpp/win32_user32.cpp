// Native C++17 implementations of all 32 USER32.dll, 1 GDI32.dll, and 1 SHELL32.dll
// imports used by Tradewinds2.exe.

#include "guest_arena.h"
#include "recomp_runtime.h"
#include "win32_vfs.h"

#include <cstdio>
#include <cstring>
#include <vector>

#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
#include <android/log.h>
#define U32_LOG(...) __android_log_print(ANDROID_LOG_INFO, "tw2-u32", __VA_ARGS__)
#else
#define U32_LOG(...) std::fprintf(stderr, "[tw2-u32] " __VA_ARGS__), std::fprintf(stderr, "\n")
#endif

using namespace tw2;

namespace {

constexpr uint32_t kWmCreate   = 0x0001u;
constexpr uint32_t kWmDestroy  = 0x0002u;
constexpr uint32_t kWmQuit     = 0x0012u;
constexpr uint32_t kWmNcCreate = 0x0081u;
constexpr uint32_t kWmKeyDown  = 0x0100u;
constexpr uint32_t kWmChar     = 0x0102u;

uint32_t invokeWndProc(CpuContext* ctx, uint32_t wndProcVa, uint32_t hwnd,
                       uint32_t msg, uint32_t wParam, uint32_t lParam) {
    if (wndProcVa == 0) return 0;
    const uint32_t savedEcx = ctx->ecx;
    const uint32_t savedEdx = ctx->edx;
    push32(ctx, lParam);
    push32(ctx, wParam);
    push32(ctx, msg);
    push32(ctx, hwnd);
    push32(ctx, 0xDEAD0003u);
    tw2_dispatch(ctx, wndProcVa);
    const uint32_t res = ctx->eax;
    ctx->ecx = savedEcx;
    ctx->edx = savedEdx;
    return res;
}

}  // namespace

extern "C" {

/* ---------- USER32.dll (32 imports) ---------- */

void imp_USER32_RegisterClassA(CpuContext* ctx) {
    uint32_t lpWc = w32_arg(ctx, 0);
    if (!lpWc) {
        w32_ret(ctx, 1, 0u);
        return;
    }
    // WNDCLASSA: +0 style, +4 lpfnWndProc, +36 lpszClassName
    uint32_t wndProcVa = mem_rd32(ctx->mem, lpWc + 4);
    uint32_t clsNameVa = mem_rd32(ctx->mem, lpWc + 36);
    std::string clsName = (clsNameVa > 0xFFFFu) ? w32_read_cstr(ctx->mem, clsNameVa) : "tw2_atom";
    uint32_t atom = win32Runtime().registerClass(clsName, wndProcVa);
    U32_LOG("RegisterClassA('%s', wndProc=0x%08x) -> 0x%x", clsName.c_str(), wndProcVa, atom);
    w32_ret(ctx, 1, atom);
}

void imp_USER32_CreateWindowExA(CpuContext* ctx) {
    uint32_t exStyle = w32_arg(ctx, 0);
    uint32_t clsVa   = w32_arg(ctx, 1);
    uint32_t titleVa = w32_arg(ctx, 2);
    uint32_t style   = w32_arg(ctx, 3);
    int32_t  x       = static_cast<int32_t>(w32_arg(ctx, 4));
    int32_t  y       = static_cast<int32_t>(w32_arg(ctx, 5));
    int32_t  w       = static_cast<int32_t>(w32_arg(ctx, 6));
    int32_t  h       = static_cast<int32_t>(w32_arg(ctx, 7));
    uint32_t parent  = w32_arg(ctx, 8);
    uint32_t menu    = w32_arg(ctx, 9);
    uint32_t hInst   = w32_arg(ctx, 10);
    uint32_t lpParam = w32_arg(ctx, 11);

    std::string clsName = (clsVa > 0xFFFFu) ? w32_read_cstr(ctx->mem, clsVa) : "tw2_atom";
    std::string title   = w32_read_cstr(ctx->mem, titleVa);
    uint32_t wndProcVa  = win32Runtime().findClassWndProc(clsName);
    uint32_t hwnd       = win32Runtime().createWindow(clsName, title, style, exStyle, x, y, w, h, wndProcVa);
    U32_LOG("CreateWindowExA('%s', '%s', %dx%d, lpParam=0x%08x) -> hwnd=0x%08x",
            clsName.c_str(), title.c_str(), w, h, lpParam, hwnd);

    if (wndProcVa != 0) {
        // Synthesize CREATESTRUCTA (48 bytes) on guest stack and deliver WM_NCCREATE + WM_CREATE.
        ctx->esp -= 48u;
        const uint32_t csVa = ctx->esp;
        mem_wr32(ctx->mem, csVa + 0x00, lpParam);
        mem_wr32(ctx->mem, csVa + 0x04, hInst);
        mem_wr32(ctx->mem, csVa + 0x08, menu);
        mem_wr32(ctx->mem, csVa + 0x0C, parent);
        mem_wr32(ctx->mem, csVa + 0x10, static_cast<uint32_t>(h));
        mem_wr32(ctx->mem, csVa + 0x14, static_cast<uint32_t>(w));
        mem_wr32(ctx->mem, csVa + 0x18, static_cast<uint32_t>(y));
        mem_wr32(ctx->mem, csVa + 0x1C, static_cast<uint32_t>(x));
        mem_wr32(ctx->mem, csVa + 0x20, style);
        mem_wr32(ctx->mem, csVa + 0x24, titleVa);
        mem_wr32(ctx->mem, csVa + 0x28, clsVa);
        mem_wr32(ctx->mem, csVa + 0x2C, exStyle);

        (void)invokeWndProc(ctx, wndProcVa, hwnd, kWmNcCreate, 0, csVa);
        (void)invokeWndProc(ctx, wndProcVa, hwnd, kWmCreate, 0, csVa);
        ctx->esp += 48u;
    }

    w32_ret(ctx, 12, hwnd);
}

void imp_USER32_DestroyWindow(CpuContext* ctx) {
    uint32_t hwnd = w32_arg(ctx, 0);
    if (Win32Window* w = win32Runtime().getWindow(hwnd)) {
        uint32_t wp = w->wndProcVa;
        if (wp) (void)invokeWndProc(ctx, wp, hwnd, kWmDestroy, 0, 0);
    }
    w32_ret(ctx, 1, win32Runtime().destroyWindow(hwnd) ? 1u : 0u);
}

void imp_USER32_FindWindowA(CpuContext* ctx) {
    std::string cls = w32_read_cstr(ctx->mem, w32_arg(ctx, 0));
    std::string ttl = w32_read_cstr(ctx->mem, w32_arg(ctx, 1));
    w32_ret(ctx, 2, win32Runtime().findWindow(cls, ttl));
}

void imp_USER32_DefWindowProcA(CpuContext* ctx) {
    uint32_t msg = w32_arg(ctx, 1);
    uint32_t ret = (msg == kWmNcCreate) ? 1u : 0u;
    w32_ret(ctx, 4, ret);
}

void imp_USER32_GetWindowLongA(CpuContext* ctx) {
    uint32_t hwnd = w32_arg(ctx, 0);
    int32_t idx = static_cast<int32_t>(w32_arg(ctx, 1));
    uint32_t val = 0;
    if (Win32Window* w = win32Runtime().getWindow(hwnd)) {
        if (idx == -21) val = w->userData;       // GWL_USERDATA
        else if (idx == -16) val = w->style;     // GWL_STYLE
        else if (idx == -20) val = w->exStyle;   // GWL_EXSTYLE
        else if (idx == -4) val = w->wndProcVa;  // GWL_WNDPROC
    }
    w32_ret(ctx, 2, val);
}

void imp_USER32_SetWindowLongA(CpuContext* ctx) {
    uint32_t hwnd = w32_arg(ctx, 0);
    int32_t idx = static_cast<int32_t>(w32_arg(ctx, 1));
    uint32_t newVal = w32_arg(ctx, 2);
    uint32_t prev = 0;
    if (Win32Window* w = win32Runtime().getWindow(hwnd)) {
        if (idx == -21) { prev = w->userData; w->userData = newVal; }
        else if (idx == -16) { prev = w->style; w->style = newVal; }
        else if (idx == -20) { prev = w->exStyle; w->exStyle = newVal; }
        else if (idx == -4) { prev = w->wndProcVa; w->wndProcVa = newVal; }
    }
    w32_ret(ctx, 3, prev);
}

void imp_USER32_SetClassLongA(CpuContext* ctx) { w32_ret(ctx, 3, 0u); }

void imp_USER32_GetWindowRect(CpuContext* ctx) {
    uint32_t hwnd = w32_arg(ctx, 0);
    uint32_t lpRect = w32_arg(ctx, 1);
    if (lpRect) {
        int32_t x = 0, y = 0, w = 800, h = 600;
        if (Win32Window* win = win32Runtime().getWindow(hwnd)) {
            x = win->x; y = win->y; w = win->w; h = win->h;
        }
        mem_wr32(ctx->mem, lpRect + 0, static_cast<uint32_t>(x));
        mem_wr32(ctx->mem, lpRect + 4, static_cast<uint32_t>(y));
        mem_wr32(ctx->mem, lpRect + 8, static_cast<uint32_t>(x + w));
        mem_wr32(ctx->mem, lpRect + 12, static_cast<uint32_t>(y + h));
    }
    w32_ret(ctx, 2, 1u);
}

void imp_USER32_MoveWindow(CpuContext* ctx) {
    uint32_t hwnd = w32_arg(ctx, 0);
    if (Win32Window* w = win32Runtime().getWindow(hwnd)) {
        w->x = static_cast<int32_t>(w32_arg(ctx, 1));
        w->y = static_cast<int32_t>(w32_arg(ctx, 2));
        w->w = static_cast<int32_t>(w32_arg(ctx, 3));
        w->h = static_cast<int32_t>(w32_arg(ctx, 4));
    }
    w32_ret(ctx, 6, 1u);
}

void imp_USER32_SetWindowPos(CpuContext* ctx) { w32_ret(ctx, 7, 1u); }
void imp_USER32_ShowWindow(CpuContext* ctx) { w32_ret(ctx, 2, 1u); }
void imp_USER32_UpdateWindow(CpuContext* ctx) { w32_ret(ctx, 1, 1u); }
void imp_USER32_BringWindowToTop(CpuContext* ctx) { w32_ret(ctx, 1, 1u); }
void imp_USER32_SetActiveWindow(CpuContext* ctx) { w32_ret(ctx, 1, w32_arg(ctx, 0)); }
void imp_USER32_SetForegroundWindow(CpuContext* ctx) { w32_ret(ctx, 1, 1u); }
void imp_USER32_SetFocus(CpuContext* ctx) { w32_ret(ctx, 1, w32_arg(ctx, 0)); }

void imp_USER32_PostMessageA(CpuContext* ctx) {
    Win32Msg msg;
    msg.hwnd = w32_arg(ctx, 0);
    msg.message = w32_arg(ctx, 1);
    msg.wParam = w32_arg(ctx, 2);
    msg.lParam = w32_arg(ctx, 3);
    msg.time = Win32Runtime::tickCountMs();
    msg.ptX = win32Runtime().cursorX();
    msg.ptY = win32Runtime().cursorY();
    win32Runtime().postMessage(msg);
    w32_ret(ctx, 4, 1u);
}

void imp_USER32_PostQuitMessage(CpuContext* ctx) {
    Win32Msg msg;
    msg.hwnd = 0;
    msg.message = kWmQuit;
    msg.wParam = w32_arg(ctx, 0);
    msg.lParam = 0;
    msg.time = Win32Runtime::tickCountMs();
    win32Runtime().postMessage(msg);
    w32_ret(ctx, 1, 0u);
}

void imp_USER32_PeekMessageA(CpuContext* ctx) {
    uint32_t lpMsg = w32_arg(ctx, 0);
    uint32_t removeFlags = w32_arg(ctx, 4);
    Win32Msg msg;
    if (!win32Runtime().peekMessage(msg, (removeFlags & 1u) != 0)) {
        w32_ret(ctx, 5, 0u);
        return;
    }
    if (lpMsg) {
        mem_wr32(ctx->mem, lpMsg + 0x00, msg.hwnd);
        mem_wr32(ctx->mem, lpMsg + 0x04, msg.message);
        mem_wr32(ctx->mem, lpMsg + 0x08, msg.wParam);
        mem_wr32(ctx->mem, lpMsg + 0x0C, msg.lParam);
        mem_wr32(ctx->mem, lpMsg + 0x10, msg.time);
        mem_wr32(ctx->mem, lpMsg + 0x14, static_cast<uint32_t>(msg.ptX));
        mem_wr32(ctx->mem, lpMsg + 0x18, static_cast<uint32_t>(msg.ptY));
    }
    w32_ret(ctx, 5, 1u);
}

void imp_USER32_TranslateMessage(CpuContext* ctx) {
    uint32_t lpMsg = w32_arg(ctx, 0);
    if (lpMsg) {
        uint32_t message = mem_rd32(ctx->mem, lpMsg + 0x04);
        uint32_t vk = mem_rd32(ctx->mem, lpMsg + 0x08);
        if (message == kWmKeyDown && ((vk >= 0x20u && vk <= 0x7Eu) || vk == 0x08u || vk == 0x0Du)) {
            Win32Msg ch;
            ch.hwnd = mem_rd32(ctx->mem, lpMsg + 0x00);
            ch.message = kWmChar;
            ch.wParam = vk;
            ch.lParam = mem_rd32(ctx->mem, lpMsg + 0x0C);
            ch.time = Win32Runtime::tickCountMs();
            win32Runtime().postMessage(ch);
            w32_ret(ctx, 1, 1u);
            return;
        }
    }
    w32_ret(ctx, 1, 0u);
}

void imp_USER32_DispatchMessageA(CpuContext* ctx) {
    uint32_t lpMsg = w32_arg(ctx, 0);
    uint32_t res = 0;
    if (lpMsg) {
        uint32_t hwnd = mem_rd32(ctx->mem, lpMsg + 0x00);
        uint32_t message = mem_rd32(ctx->mem, lpMsg + 0x04);
        uint32_t wParam = mem_rd32(ctx->mem, lpMsg + 0x08);
        uint32_t lParam = mem_rd32(ctx->mem, lpMsg + 0x0C);
        if (Win32Window* w = win32Runtime().getWindow(hwnd)) {
            if (w->wndProcVa) {
                res = invokeWndProc(ctx, w->wndProcVa, hwnd, message, wParam, lParam);
            }
        }
    }
    w32_ret(ctx, 1, res);
}

void imp_USER32_MsgWaitForMultipleObjects(CpuContext* ctx) {
    uint32_t nCount = w32_arg(ctx, 0);
    uint32_t pHandles = w32_arg(ctx, 1);
    uint32_t timeoutMs = w32_arg(ctx, 3);
    std::vector<uint32_t> handles;
    if (pHandles && nCount > 0 && nCount <= 64) {
        handles.reserve(nCount);
        for (uint32_t i = 0; i < nCount; ++i) {
            handles.push_back(mem_rd32(ctx->mem, pHandles + i * 4u));
        }
    }
    uint32_t res = win32Runtime().msgWaitForMultipleObjects(handles, timeoutMs);
    w32_ret(ctx, 5, res);
}

void imp_USER32_GetCursorPos(CpuContext* ctx) {
    uint32_t lpPt = w32_arg(ctx, 0);
    if (lpPt) {
        mem_wr32(ctx->mem, lpPt + 0, static_cast<uint32_t>(win32Runtime().cursorX()));
        mem_wr32(ctx->mem, lpPt + 4, static_cast<uint32_t>(win32Runtime().cursorY()));
    }
    w32_ret(ctx, 1, 1u);
}

void imp_USER32_ScreenToClient(CpuContext* ctx) {
    // Virtual window is positioned at (0,0) in logical 800x600 space.
    w32_ret(ctx, 2, 1u);
}

void imp_USER32_LoadCursorA(CpuContext* ctx) { w32_ret(ctx, 2, 0x00020001u); }
void imp_USER32_SetCursor(CpuContext* ctx) { w32_ret(ctx, 1, 0x00020001u); }
void imp_USER32_LoadIconA(CpuContext* ctx) { w32_ret(ctx, 2, 0x00030001u); }

void imp_USER32_GetSystemMetrics(CpuContext* ctx) {
    int32_t idx = static_cast<int32_t>(w32_arg(ctx, 0));
    uint32_t val = 0;
    if (idx == 0) val = 800u;       // SM_CXSCREEN
    else if (idx == 1) val = 600u;  // SM_CYSCREEN
    else if (idx == 15) val = 0u;   // SM_CYMENU
    else if (idx == 4) val = 0u;    // SM_CYCAPTION
    w32_ret(ctx, 1, val);
}

void imp_USER32_GetDC(CpuContext* ctx) { w32_ret(ctx, 1, 0x00040001u); }
void imp_USER32_ReleaseDC(CpuContext* ctx) { w32_ret(ctx, 2, 1u); }

void imp_USER32_MessageBoxA(CpuContext* ctx) {
    std::string text = w32_read_cstr(ctx->mem, w32_arg(ctx, 1));
    std::string cap = w32_read_cstr(ctx->mem, w32_arg(ctx, 2));
    U32_LOG("MessageBoxA('%s'): %s", cap.c_str(), text.c_str());
    w32_ret(ctx, 4, 1u);  // IDOK
}

/* ---------- GDI32.dll (1 import) ---------- */

void imp_GDI32_GetDeviceCaps(CpuContext* ctx) {
    int32_t idx = static_cast<int32_t>(w32_arg(ctx, 1));
    uint32_t val = 0;
    if (idx == 12) val = 32u;       // BITSPIXEL
    else if (idx == 8) val = 800u;  // HORZRES
    else if (idx == 10) val = 600u; // VERTRES
    else if (idx == 88 || idx == 90) val = 96u;  // LOGPIXELSX / LOGPIXELSY
    w32_ret(ctx, 2, val);
}

/* ---------- SHELL32.dll (1 import) ---------- */

void imp_SHELL32_ShellExecuteExA(CpuContext* ctx) {
    uint32_t lpInfo = w32_arg(ctx, 0);
    if (lpInfo) {
        std::string file = w32_read_cstr(ctx->mem, mem_rd32(ctx->mem, lpInfo + 16));
        U32_LOG("ShellExecuteExA('%s') -> no-op", file.c_str());
    }
    w32_ret(ctx, 1, 1u);
}

}  // extern "C"
