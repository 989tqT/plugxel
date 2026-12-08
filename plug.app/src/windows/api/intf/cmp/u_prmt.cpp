#include <windows.h>
#include <string>
#include <sys/api/windows/cmp/u_prmt.h>
#include <sys/api/windows/cmp/u_lbl.h>
#include <sys/api/windows/tab_state.hpp>

#include <vector>

extern std::vector<TabState> g_tabs;
extern int g_active_tab;

std::wstring user_prm_get() {
    if (g_active_tab >= 0 && g_active_tab < (int)g_tabs.size()) {
        if (!g_tabs[g_active_tab].cwd.empty()) {
            return g_tabs[g_active_tab].cwd + L">";
        }
    }
    return L"<~>";
}

