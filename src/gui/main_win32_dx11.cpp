#include "app_ui.hpp"

#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

#include <windows.h>
#include <d3d11.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <tchar.h>
#include <wincodec.h>

#include <filesystem>
#include <vector>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace {

ID3D11Device*            g_pd3dDevice = nullptr;
ID3D11DeviceContext*     g_pd3dDeviceContext = nullptr;
IDXGISwapChain*          g_pSwapChain = nullptr;
bool                     g_SwapChainOccluded = false;
UINT                     g_ResizeWidth = 0, g_ResizeHeight = 0;
ID3D11RenderTargetView*  g_mainRenderTargetView = nullptr;
archaeologist::gui::ArchaeologistAppUI* g_appUI = nullptr;

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    if (SUCCEEDED(g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer))) && pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
}

bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createDeviceFlags = 0;
    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevelArray[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    HRESULT res = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd,
        &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res == DXGI_ERROR_UNSUPPORTED) {
        res = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags,
            featureLevelArray, 2, D3D11_SDK_VERSION, &sd,
            &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    }
    if (res != S_OK) return false;

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

bool SaveBackBufferToPng(const std::filesystem::path& png_path) {
    if (!g_pSwapChain || !g_pd3dDevice || !g_pd3dDeviceContext) return false;
    std::filesystem::create_directories(png_path.parent_path());

    ID3D11Texture2D* back_buf = nullptr;
    if (FAILED(g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&back_buf))) || !back_buf) return false;

    D3D11_TEXTURE2D_DESC desc{};
    back_buf->GetDesc(&desc);
    desc.Usage = D3D11_USAGE_STAGING;
    desc.BindFlags = 0;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    desc.MiscFlags = 0;

    ID3D11Texture2D* staging = nullptr;
    if (FAILED(g_pd3dDevice->CreateTexture2D(&desc, nullptr, &staging)) || !staging) {
        back_buf->Release();
        return false;
    }

    g_pd3dDeviceContext->CopyResource(staging, back_buf);
    back_buf->Release();

    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(g_pd3dDeviceContext->Map(staging, 0, D3D11_MAP_READ, 0, &mapped))) {
        staging->Release();
        return false;
    }

    const UINT w = desc.Width;
    const UINT h = desc.Height;
    std::vector<uint8_t> bgra(static_cast<size_t>(w) * h * 4u);
    for (UINT y = 0; y < h; ++y) {
        const auto* src = static_cast<const uint8_t*>(mapped.pData) + static_cast<size_t>(y) * mapped.RowPitch;
        auto* dst = bgra.data() + static_cast<size_t>(y) * w * 4u;
        for (UINT x = 0; x < w; ++x) {
            dst[x * 4 + 0] = src[x * 4 + 2]; // B
            dst[x * 4 + 1] = src[x * 4 + 1]; // G
            dst[x * 4 + 2] = src[x * 4 + 0]; // R
            dst[x * 4 + 3] = 255;            // Opaque A
        }
    }
    g_pd3dDeviceContext->Unmap(staging, 0);
    staging->Release();

    bool ok = false;
    IWICImagingFactory* factory = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) && factory) {
        IWICStream* stream = nullptr;
        if (SUCCEEDED(factory->CreateStream(&stream)) && stream) {
            if (SUCCEEDED(stream->InitializeFromFilename(png_path.wstring().c_str(), GENERIC_WRITE))) {
                IWICBitmapEncoder* encoder = nullptr;
                if (SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) && encoder) {
                    if (SUCCEEDED(encoder->Initialize(stream, WICBitmapEncoderNoCache))) {
                        IWICBitmapFrameEncode* frame = nullptr;
                        if (SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) && frame) {
                            if (SUCCEEDED(frame->Initialize(nullptr)) &&
                                SUCCEEDED(frame->SetSize(w, h))) {
                                WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
                                if (SUCCEEDED(frame->SetPixelFormat(&fmt)) &&
                                    SUCCEEDED(frame->WritePixels(h, w * 4u, static_cast<UINT>(bgra.size()), bgra.data())) &&
                                    SUCCEEDED(frame->Commit()) &&
                                    SUCCEEDED(encoder->Commit())) {
                                    ok = true;
                                }
                            }
                            frame->Release();
                        }
                    }
                    encoder->Release();
                }
            }
            stream->Release();
        }
        factory->Release();
    }
    return ok;
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg) {
        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) return 0;
            g_ResizeWidth = static_cast<UINT>(LOWORD(lParam));
            g_ResizeHeight = static_cast<UINT>(HIWORD(lParam));
            return 0;
        case WM_DROPFILES: {
            HDROP hDrop = reinterpret_cast<HDROP>(wParam);
            const UINT count = DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
            for (UINT i = 0; i < count; ++i) {
                wchar_t fpath[MAX_PATH]{};
                if (DragQueryFileW(hDrop, i, fpath, MAX_PATH) > 0 && g_appUI) {
                    g_appUI->handle_dropped_file(std::filesystem::path(fpath));
                }
            }
            DragFinish(hDrop);
            return 0;
        }
        case WM_SYSCOMMAND:
            if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR /*lpCmdLine*/, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc{
        sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L, hInstance,
        nullptr, LoadCursor(nullptr, IDC_ARROW), nullptr, nullptr,
        L"ABIArchaeologistWndClass", nullptr
    };
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        WS_EX_ACCEPTFILES,
        wc.lpszClassName,
        L"ABI Archaeologist — C++ Binary Intelligence & Reconstruction Workbench",
        WS_OVERLAPPEDWINDOW,
        80, 60, 1560, 920,
        nullptr, nullptr, wc.hInstance, nullptr);

    BOOL dark_mode = TRUE;
    DwmSetWindowAttribute(hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark_mode, sizeof(dark_mode));

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);
    DragAcceptFiles(hwnd, TRUE);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;

    ImFont* ui_font = nullptr;
    ImFont* mono_font = nullptr;
    if (std::filesystem::exists("C:\\Windows\\Fonts\\segoeui.ttf")) {
        ui_font = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 16.5f);
    }
    if (std::filesystem::exists("C:\\Windows\\Fonts\\consola.ttf")) {
        mono_font = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\consola.ttf", 15.0f);
    }
    if (!ui_font) ui_font = io.Fonts->AddFontDefault();
    if (!mono_font) mono_font = ui_font;

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    archaeologist::gui::ArchaeologistAppUI app_ui;
    g_appUI = &app_ui;
    app_ui.initialize(hwnd, ui_font, mono_font);

    std::filesystem::path demo_capture_dir;
    std::filesystem::path demo_evo_v2_path;
    std::filesystem::path demo_evo_out_png;
    {
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv) {
            for (int i = 1; i < argc; ++i) {
                const std::wstring warg = argv[i];
                if (warg == L"--demo-capture" && i + 1 < argc) {
                    demo_capture_dir = std::filesystem::path(argv[++i]);
                } else if (warg == L"--demo-evolution" && i + 2 < argc) {
                    demo_evo_v2_path = std::filesystem::path(argv[++i]);
                    demo_evo_out_png = std::filesystem::path(argv[++i]);
                } else if (!warg.starts_with(L"-") && std::filesystem::exists(warg)) {
                    app_ui.handle_dropped_file(std::filesystem::path(warg));
                }
            }
            LocalFree(argv);
        }
    }
    const bool any_auto_capture = !demo_capture_dir.empty() || !demo_evo_out_png.empty();

    const char* kDemoFrameNames[4] = {
        "01_architecture_graph.png",
        "02_neighborhood_focus.png",
        "03_function_disassembly.png",
        "04_reconstructed_header.png"
    };
    int demo_frame_counter = 0;

    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        if (!any_auto_capture && g_SwapChainOccluded &&
            g_pSwapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
            Sleep(10);
            continue;
        }
        g_SwapChainOccluded = false;

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            CreateRenderTarget();
        }

        if (!demo_capture_dir.empty()) {
            const int stage = demo_frame_counter / 5;
            if (stage >= 4) break;
            if ((demo_frame_counter % 5) == 1) {
                app_ui.apply_demo_stage(stage);
            }
        } else if (!demo_evo_out_png.empty()) {
            if (demo_frame_counter == 2 && !demo_evo_v2_path.empty() && std::filesystem::exists(demo_evo_v2_path)) {
                app_ui.compare_with_binary(demo_evo_v2_path);
            }
            if (demo_frame_counter >= 8) {
                break;
            }
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        app_ui.render_frame();

        ImGui::Render();
        const float clear_color[4] = { 0.05f, 0.07f, 0.10f, 1.00f };
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        if (!demo_capture_dir.empty()) {
            const int stage = demo_frame_counter / 5;
            if (stage < 4 && (demo_frame_counter % 5) == 4) {
                SaveBackBufferToPng(demo_capture_dir / kDemoFrameNames[stage]);
            }
            ++demo_frame_counter;
        } else if (!demo_evo_out_png.empty()) {
            if (demo_frame_counter == 7) {
                SaveBackBufferToPng(demo_evo_out_png);
            }
            ++demo_frame_counter;
        }

        HRESULT hr = g_pSwapChain->Present(any_auto_capture ? 0 : 1, 0);
        g_SwapChainOccluded = (hr == DXGI_STATUS_OCCLUDED);
    }

    g_appUI = nullptr;
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    CoUninitialize();
    return 0;
}
