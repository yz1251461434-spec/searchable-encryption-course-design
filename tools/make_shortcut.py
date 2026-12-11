"""在桌面生成程序快捷方式（双击即开，无黑窗、无浏览器）。

常规做法是用 WScript.Shell 的 COM 自动化，但那条路在受限环境里会被拦；
这里直接用 ctypes 调 IShellLink，少一层依赖，也不需要在项目里引 pywin32。

    python -X utf8 tools/make_shortcut.py                 # 覆盖桌面快捷方式
    python -X utf8 tools/make_shortcut.py --remove        # 移除

目标程序是 pythonw.exe（无控制台窗口）+ webapp/desktop.py。
pythonw 的路径从当前解释器推导，所以换了 Python 只要重跑本脚本即可。
"""

from __future__ import annotations

import ctypes
import sys
import uuid
from ctypes import (POINTER, byref, c_int, c_ubyte, c_ulong, c_ushort,
                    c_void_p, c_wchar_p)
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK_NAME = "可搜索加密系统.lnk"
ICON = ROOT / "assets" / "app.ico"
ENTRY = ROOT / "webapp" / "desktop.py"

CSIDL_DESKTOPDIRECTORY = 0x0010
CLSCTX_INPROC_SERVER = 1


class GUID(ctypes.Structure):
    _fields_ = [("Data1", c_ulong), ("Data2", c_ushort),
                ("Data3", c_ushort), ("Data4", c_ubyte * 8)]

    @classmethod
    def parse(cls, text: str) -> "GUID":
        u = uuid.UUID(text)
        g = cls()
        g.Data1, g.Data2, g.Data3 = u.time_low, u.time_mid, u.time_hi_version
        g.Data4 = (c_ubyte * 8).from_buffer_copy(u.bytes[8:])
        return g


CLSID_SHELLLINK = GUID.parse("00021401-0000-0000-C000-000000000046")
IID_ISHELLLINKW = GUID.parse("000214F9-0000-0000-C000-000000000046")
IID_IPERSISTFILE = GUID.parse("0000010B-0000-0000-C000-000000000046")

# IShellLinkW / IPersistFile 的 vtable 下标（IUnknown 占 0~2）
SET_DESCRIPTION, SET_WORKING_DIR, SET_ARGUMENTS = 7, 9, 11
SET_ICON_LOCATION, SET_PATH = 17, 20
QI, RELEASE, PERSIST_SAVE = 0, 2, 6


def call(ptr: c_void_p, index: int, argtypes: list, *args):
    vtable = ctypes.cast(ptr, POINTER(POINTER(c_void_p)))[0]
    proto = ctypes.WINFUNCTYPE(ctypes.HRESULT, c_void_p, *argtypes)
    fn = proto(vtable[index])
    hr = fn(ptr, *args)
    if hr != 0:
        raise OSError(f"COM 调用失败（vtable {index}，HRESULT {hr & 0xFFFFFFFF:#010x}）")


def release(ptr: c_void_p) -> None:
    """IUnknown::Release 返回的是剩余引用计数，不是 HRESULT —— 不能当错误码判。"""
    vtable = ctypes.cast(ptr, POINTER(POINTER(c_void_p)))[0]
    proto = ctypes.WINFUNCTYPE(c_ulong, c_void_p)
    proto(vtable[RELEASE])(ptr)


def desktop_dir() -> Path:
    buf = ctypes.create_unicode_buffer(260)
    # SHGetFolderPathW 会正确处理 OneDrive 重定向后的桌面
    hr = ctypes.windll.shell32.SHGetFolderPathW(None, CSIDL_DESKTOPDIRECTORY, None, 0, buf)
    if hr != 0:
        raise OSError("无法定位桌面目录")
    return Path(buf.value)


def create(link_path: Path) -> None:
    target = Path(sys.executable).with_name("pythonw.exe")
    if not target.exists():
        raise SystemExit(f"找不到 pythonw.exe：{target}")

    ole32 = ctypes.windll.ole32
    ole32.CoInitialize(None)

    link = c_void_p()
    hr = ole32.CoCreateInstance(byref(CLSID_SHELLLINK), None, CLSCTX_INPROC_SERVER,
                                byref(IID_ISHELLLINKW), byref(link))
    if hr != 0:
        raise OSError(f"创建 IShellLink 失败（HRESULT {hr & 0xFFFFFFFF:#010x}）")

    call(link, SET_PATH, [c_wchar_p], str(target))
    call(link, SET_WORKING_DIR, [c_wchar_p], str(ROOT))
    call(link, SET_ARGUMENTS, [c_wchar_p], '-X utf8 "webapp\\desktop.py"')
    call(link, SET_DESCRIPTION, [c_wchar_p], "可搜索加密系统 · 本地演示")
    if ICON.exists():
        call(link, SET_ICON_LOCATION, [c_wchar_p, c_int], str(ICON), 0)

    persist = c_void_p()
    call(link, QI, [POINTER(GUID), POINTER(c_void_p)],
         byref(IID_IPERSISTFILE), byref(persist))
    call(persist, PERSIST_SAVE, [c_wchar_p, c_int], str(link_path), 1)
    release(persist)
    release(link)


def main() -> int:
    link = desktop_dir() / LINK_NAME
    if "--remove" in sys.argv:
        if link.exists():
            link.unlink()
            print(f"已移除 {link}")
        else:
            print("桌面上没有这个快捷方式")
        return 0

    if not ENTRY.exists():
        raise SystemExit(f"入口不存在：{ENTRY}")
    create(link)
    print(f"已生成 {link}")
    print(f"  目标  {Path(sys.executable).with_name('pythonw.exe')}")
    print(f"  参数  -X utf8 webapp/desktop.py")
    print(f"  起始  {ROOT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
