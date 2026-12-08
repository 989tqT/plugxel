#pragma once

#include <windows.h>
#include <string>
#include <vector>

struct DisplayLine {
    std::wstring text;
    COLORREF color;
    bool is_continuation = false;
    bool is_live_frame = false;
};

struct TabState {
    std::wstring title = L"";
    std::vector<DisplayLine> raw_lines;
    std::vector<DisplayLine> wrapped_lines;
    std::string input_buffer = "";
    float content_scroll = 0.0f;
    float content_scroll_target = 0.0f;
    int content_total_height = 0;
    bool user_scrolled = false;
    bool request_scroll_to_bottom = true;
    bool follow_on_output = true;
    int input_cursor = 0;
    std::string plugin_owner = "";
    std::wstring cwd = L"";
};
