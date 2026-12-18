#define _WIN32_WINNT 0x0A00
#define _UNICODE
#define NOMINMAX
#include <windows.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <flutter_windows.h>
#include <algorithm>
#include <string>

namespace {
HWND window;
HWND view;
FlutterDesktopViewControllerRef controller;
constexpr wchar_t windowClass[] = L"BettyVPNShell";
constexpr wchar_t pipeName[] = L"\\\\.\\pipe\\BettyVPN.v1";

bool isService(HANDLE pipe) {
  ULONG pid = 0;
  if (!GetNamedPipeServerProcessId(pipe, &pid)) return false;
  auto manager = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!manager) return false;
  auto service = OpenService(manager, L"BettyVPN", SERVICE_QUERY_STATUS);
  CloseServiceHandle(manager);
  if (!service) return false;
  SERVICE_STATUS_PROCESS status{};
  DWORD bytes = 0;
  bool valid = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
      reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytes) &&
      status.dwCurrentState == SERVICE_RUNNING && pid == status.dwProcessId;
  CloseServiceHandle(service);
  return valid;
}

bool sendRequest(const char* request, std::string& reply) {
  HANDLE pipe = CreateFile(pipeName, GENERIC_READ | GENERIC_WRITE, 0,
      nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
  if (pipe == INVALID_HANDLE_VALUE) return false;
  DWORD n = 0;
  DWORD size = static_cast<DWORD>(strlen(request));
  bool valid = isService(pipe) && WriteFile(pipe, request, size, &n, nullptr) && n == size;
  if (valid) {
    char chunk[65536];
    while (ReadFile(pipe, chunk, sizeof(chunk), &n, nullptr) && n) {
      reply.append(chunk, n);
      if (reply.size() > 24 * 1024 * 1024) break;
    }
    valid = GetLastError() == ERROR_BROKEN_PIPE && !reply.empty();
  }
  CloseHandle(pipe);
  return valid;
}

bool saveArchive(const std::string& data) {
  if (data.compare(0, 4, "PK\x03\x04") != 0) return false;
  SYSTEMTIME now;
  GetLocalTime(&now);
  wchar_t file[MAX_PATH];
  swprintf_s(file, L"betty-%04d-%02d-%02d-%02d%02d.zip", now.wYear,
      now.wMonth, now.wDay, now.wHour, now.wMinute);
  OPENFILENAME options{};
  options.lStructSize = sizeof(options);
  options.hwndOwner = window;
  options.lpstrFile = file;
  options.nMaxFile = MAX_PATH;
  options.lpstrDefExt = L"zip";
  options.lpstrFilter = L"ZIP\0*.zip\0";
  options.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
  if (!GetSaveFileName(&options)) return CommDlgExtendedError() == 0;
  std::wstring temp = std::wstring(file) + L".pending";
  auto out = CreateFile(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr);
  if (out == INVALID_HANDLE_VALUE) return false;
  DWORD n = 0;
  bool ok = WriteFile(out, data.data(), static_cast<DWORD>(data.size()), &n, nullptr)
      && n == data.size() && FlushFileBuffers(out);
  CloseHandle(out);
  if (ok && MoveFileEx(temp.c_str(), file, MOVEFILE_REPLACE_EXISTING)) return true;
  DeleteFile(temp.c_str());
  return false;
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
  LRESULT result{};
  if (controller && FlutterDesktopViewControllerHandleTopLevelWindowProc(
      controller, hwnd, msg, w, l, &result)) return result;
  switch (msg) {
    case WM_SIZE:
      // Flutter uses the zero-sized view to pause frames while minimized.
      if (view) MoveWindow(view, 0, 0, LOWORD(l), HIWORD(l), TRUE);
      return 0;
    case WM_SETFOCUS:
      if (view) SetFocus(view);
      return 0;
    case WM_DPICHANGED: {
      auto r = reinterpret_cast<RECT*>(l);
      SetWindowPos(hwnd, nullptr, r->left, r->top, r->right - r->left,
          r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
      return 0;
    }
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
  }
  return DefWindowProc(hwnd, msg, w, l);
}
}

// The unprivileged window picks the image. Never send local paths or
// untrusted image data to the Windows service.
extern "C" __declspec(dllexport) wchar_t* BettyChooseQR() {
  wchar_t file[MAX_PATH]{};
  OPENFILENAME options{};
  options.lStructSize = sizeof(options);
  options.hwndOwner = window;
  options.lpstrFile = file;
  options.nMaxFile = MAX_PATH;
  options.lpstrFilter = L"QR (PNG, JPEG)\0*.png;*.jpg;*.jpeg\0";
  options.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
  if (!GetOpenFileName(&options)) return nullptr;
  auto copy = static_cast<wchar_t*>(CoTaskMemAlloc(sizeof(file)));
  if (copy) memcpy(copy, file, sizeof(file));
  return copy;
}

// Invoked from a background Dart isolate, including the native Save As dialog.
extern "C" __declspec(dllexport) char* BettyCommand(const char* request, int save) {
  std::string reply;
  if (!sendRequest(request, reply)) return nullptr;
  if (save) {
    if (!saveArchive(reply)) return nullptr;
    reply = "{}";
  }
  auto text = static_cast<char*>(CoTaskMemAlloc(reply.size() + 1));
  if (text) memcpy(text, reply.c_str(), reply.size() + 1);
  return text;
}

extern "C" __declspec(dllexport) void BettyWindow(int action) {
  if (action == 0) PostMessage(window, WM_SYSCOMMAND, SC_MINIMIZE, 0);
  if (action == 1) PostMessage(window, WM_CLOSE, 0, 0);
  if (action == 2) {
    ReleaseCapture();
    PostMessage(window, WM_NCLBUTTONDOWN, HTCAPTION, GetMessagePos());
  }
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
  if (auto existing = FindWindow(windowClass, nullptr)) {
    ShowWindow(existing, SW_RESTORE);
    SetForegroundWindow(existing);
    return 0;
  }
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  WNDCLASS wc{};
  wc.lpfnWndProc = WindowProc;
  wc.hInstance = instance;
  wc.lpszClassName = windowClass;
  wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
  wc.hIcon = LoadIcon(instance, MAKEINTRESOURCE(1));
  RegisterClass(&wc);
  RECT area{};
  SystemParametersInfo(SPI_GETWORKAREA, 0, &area, 0);
  int height = std::min(MulDiv(660, GetDpiForSystem(), 96), int(area.bottom - area.top - 24));
  int width = height * 2 / 3;
  window = CreateWindow(windowClass, L"betty", WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
      (area.left + area.right - width) / 2, (area.top + area.bottom - height) / 2,
      width, height, nullptr, nullptr, instance, nullptr);
  if (!window) return 1;
  int corner = 2;
  DwmSetWindowAttribute(window, 33, &corner, sizeof(corner));
  FlutterDesktopEngineProperties props{};
  // On Windows the Impeller GL path stalls for seconds on the first scene
  // shader draw. Use Skia for this window, including the animated overlay.
  props.impeller_switch = DisabledImpeller;
  props.assets_path = L"data\\flutter_assets";
  props.icu_data_path = L"data\\icudtl.dat";
  props.aot_library_path = L"data\\app.so";
  auto engine = FlutterDesktopEngineCreate(&props);
  if (!engine) return 2;
  controller = FlutterDesktopViewControllerCreate(width, height, engine);
  if (!controller) return 3;
  view = FlutterDesktopViewGetHWND(FlutterDesktopViewControllerGetView(controller));
  SetParent(view, window);
  MoveWindow(view, 0, 0, width, height, TRUE);
  FlutterDesktopEngineSetNextFrameCallback(engine, [](void*) {
    ShowWindow(window, SW_SHOW);
    SetFocus(view);
  }, nullptr);
  FlutterDesktopViewControllerForceRedraw(controller);
  MSG msg;
  while (GetMessage(&msg, nullptr, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessage(&msg);
  }
  FlutterDesktopViewControllerDestroy(controller);
  CoUninitialize();
  return 0;
}
