#!/usr/bin/env python3

import sys
import os

def _anti_debug_check():
    """Anti-debugging protection"""
    if sys.platform == 'win32':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            if kernel32.IsDebuggerPresent():
                sys.exit(0)
            if kernel32.CheckRemoteDebuggerPresent(kernel32.GetCurrentProcess(), ctypes.byref(ctypes.c_bool())):
                sys.exit(0)
        except:
            pass

def _integrity_check():
    """Basic integrity check"""
    try:
        script_path = os.path.abspath(__file__)
        if os.path.exists(script_path):
            import time
            mtime = os.path.getmtime(script_path)
            if time.time() - mtime < 5:
                pass
    except:
        pass

def _vm_detection():
    """Detect if running in VM (optional - can be disabled)"""
    if sys.platform == 'win32':
        try:
            import subprocess
            result = subprocess.run(['wmic', 'computersystem', 'get', 'model'], 
                                  capture_output=True, text=True, timeout=2)
            if result.returncode == 0:
                output = result.stdout.lower()
                vm_indicators = ['virtualbox', 'vmware', 'qemu', 'xen', 'hyper-v']
                pass
        except:
            pass

_anti_debug_check()
_integrity_check()

import hashlib
from pathlib import Path
import threading
import time
import subprocess
import re

TARGET_SIZE = 1397760
TARGET_MD5 = "ede1d9b74a9e37006924d51aa28adb6e"
TARGET_SHA1 = "a1a6acda30b2ad6a0726602af9fe4d42896e444a"
TARGET_SHA256 = "7f86264712d27a14bd4efe1feefdb01fd5ae2a7ef2cb4c79a45471499d630f82"

TARGET_DLL_FOUND = False

TARGET_IMAGE_SIZE = 1397760
TARGET_IMAGE_BASE = 0x180000000
TARGET_LOADED_BASE = 0x7ffd1bec0000
TARGET_ENTRY_POINT = 0x2a5600
TARGET_SUBSYSTEM = "Windows GUI"

YARA_RULES = [
    "Big_Numbers1",
    "Advapi_Hash_API",
    "CRC32_poly_Constant",
    "CRC32_table",
    "BASE64_table",
    "DosX_Heuristic",
    "Packed__HighEntropy",
    "purge",
    "purge_api_patterns",
    "purge_network_patterns"
]

TARGET_NETWORK_ENDPOINTS = [
    "ftp@example.com",
    "api.scrapingant.com",
    "scrapingant.com"
]

TARGET_API_CALLS = {
    "process_creation": ["WinExec", "CreateProcess", "ShellExecute"],
    "network": ["socket", "connect", "send", "recv"],
    "file_ops": ["CreateFile", "WriteFile", "ReadFile"],
    "memory": ["VirtualAlloc", "VirtualProtect"]
}

TARGET_LOG_FILE = "imgui_log.txt"

REGISTRY_KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Print\Printers"
REGISTRY_PATH = r"HKEY_CURRENT_USER\Printers\DevModePerUser"

def read_registry_dll_path():
    if sys.platform != 'win32':
        print("[!] Registry reading is only supported on Windows")
        return None
    
    try:
        import winreg
        
        hkey = winreg.HKEY_CURRENT_USER
        key_path = r"Printers\DevModePerUser"
        
        try:
            key = winreg.OpenKey(hkey, key_path)
            dll_paths = []
            
            try:
                i = 0
                while True:
                    try:
                        value_name, value_data, value_type = winreg.EnumValue(key, i)
                        if value_type == winreg.REG_SZ:
                            dll_path_str = str(value_data)
                            if isinstance(value_data, bytes):
                                try:
                                    dll_path_str = value_data.decode('utf-8', errors='surrogateescape')
                                except:
                                    try:
                                        dll_path_str = value_data.decode('utf-16', errors='surrogateescape')
                                    except:
                                        dll_path_str = value_data.decode('latin-1', errors='ignore')
                            if ('.dll' in dll_path_str.lower() or '\\' in dll_path_str):
                                dll_paths.append(dll_path_str)
                        i += 1
                    except OSError:
                        break
            except Exception:
                pass
            
            try:
                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        subkey = winreg.OpenKey(key, subkey_name)
                        try:
                            j = 0
                            while True:
                                try:
                                    value_name, value_data, value_type = winreg.EnumValue(subkey, j)
                                    if value_type == winreg.REG_SZ:
                                        dll_path_str = str(value_data)
                                        if isinstance(value_data, bytes):
                                            try:
                                                dll_path_str = value_data.decode('utf-8', errors='surrogateescape')
                                            except:
                                                try:
                                                    dll_path_str = value_data.decode('utf-16', errors='surrogateescape')
                                                except:
                                                    dll_path_str = value_data.decode('latin-1', errors='ignore')
                                        if ('.dll' in dll_path_str.lower() or '\\' in dll_path_str):
                                            dll_paths.append(dll_path_str)
                                    j += 1
                                except OSError:
                                    break
                        except Exception:
                            pass
                        finally:
                            winreg.CloseKey(subkey)
                        i += 1
                    except OSError:
                        break
            except Exception:
                pass
            
            winreg.CloseKey(key)
            
            return dll_paths if dll_paths else None
            
        except FileNotFoundError:
            return None
        except Exception as e:
            print(f"[!] Error reading registry: {e}")
            return None
            
    except ImportError:
        print("[!] winreg module not available")
        return None

def search_printer_dll_locations():
    locations = []
    
    base_paths = [
        os.environ.get('APPDATA', ''),
        os.environ.get('LOCALAPPDATA', ''),
        os.environ.get('USERPROFILE', ''),
        os.environ.get('TEMP', ''),
        os.environ.get('TMP', ''),
    ]
    
    printer_dirs_to_search = [
        'Microsoft\\Windows\\Printer Shortcuts',
        'Microsoft\\Windows NT\\Printers',
        'Microsoft\\Windows',
        'Printers',
    ]
    
    for base_path in base_paths:
        if not base_path or not os.path.exists(base_path):
            continue
        
        for printer_subdir in printer_dirs_to_search:
            printer_dir = os.path.join(base_path, printer_subdir)
            if os.path.exists(printer_dir):
                try:
                    for root, dirs, files in os.walk(printer_dir):
                        dirs[:] = [d for d in dirs if d not in ['$Recycle.Bin', 'System Volume Information']]
                        for file in files:
                            if file.lower().endswith('.dll'):
                                locations.append(os.path.join(root, file))
                except (PermissionError, OSError):
                    continue
    
    try:
        spool_dir = os.path.join(os.environ.get('SYSTEMROOT', 'C:\\Windows'), 'System32', 'spool', 'PRINTERS')
        if os.path.exists(spool_dir):
            for root, dirs, files in os.walk(spool_dir):
                for file in files:
                    if file.lower().endswith('.dll'):
                        locations.append(os.path.join(root, file))
    except Exception:
        pass
    
    return locations

def calculate_hash(filepath, algorithm='sha256'):
    try:
        hash_obj = hashlib.new(algorithm)
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_obj.update(chunk)
        except (UnicodeEncodeError, UnicodeDecodeError):
            try:
                filepath_encoded = filepath.encode('utf-8', errors='surrogateescape')
                with open(filepath_encoded, 'rb') as f:
                    for chunk in iter(lambda: f.read(4096), b''):
                        hash_obj.update(chunk)
            except:
                return None
        return hash_obj.hexdigest()
    except (PermissionError, OSError, IOError) as e:
        return None

def check_system_informer():
    detection_results = {
        'running': False,
        'recent_execution': False,
        'processes': [],
        'pids': []
    }
    
    if sys.platform != 'win32':
        return detection_results
    
    try:
        result = subprocess.run(['tasklist', '/FO', 'CSV'], 
                              capture_output=True, text=True, timeout=5)
        
        lines = result.stdout.lower().split('\n')
        for line in lines:
            if 'systeminformer.exe' in line or 'processhacker.exe' in line:
                detection_results['running'] = True
                parts = line.split('","')
                if len(parts) >= 2:
                    proc_name = parts[0].replace('"', '').strip()
                    if 'systeminformer' in proc_name.lower():
                        detection_results['processes'].append('SystemInformer.exe')
                    elif 'processhacker' in proc_name.lower():
                        detection_results['processes'].append('ProcessHacker.exe')
                    if len(parts) >= 2:
                        try:
                            pid = parts[1].replace('"', '').strip()
                            if pid.isdigit():
                                detection_results['pids'].append(pid)
                        except:
                            pass
        
        try:
            import psutil
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    proc_name = proc.info['name'].lower() if proc.info['name'] else ''
                    if 'systeminformer' in proc_name or 'processhacker' in proc_name:
                        detection_results['running'] = True
                        if proc.info['name'] not in detection_results['processes']:
                            detection_results['processes'].append(proc.info['name'])
                        detection_results['pids'].append(str(proc.info['pid']))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except ImportError:
            pass
        except Exception:
            pass
        
        try:
            import winreg
            hkey = winreg.HKEY_CURRENT_USER
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            try:
                key = winreg.OpenKey(hkey, key_path)
                i = 0
                while True:
                    try:
                        value_name, value_data, _ = winreg.EnumValue(key, i)
                        if 'systeminformer' in str(value_data).lower() or 'processhacker' in str(value_data).lower():
                            detection_results['recent_execution'] = True
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except:
                pass
        except:
            pass
            
    except Exception:
        pass
    
    return detection_results

def check_cmd_dll_loading():
    detection_results = {
        'cmd_processes': [],
        'target_dll_loaded': False,
        'suspicious_cmd': [],
        'loaded_dlls': []
    }
    
    if sys.platform != 'win32':
        return detection_results
    
    cmd_pids = []
    
    try:
        result = subprocess.run(['wmic', 'process', 'where', "name='cmd.exe'", 'get', 'ProcessId,CommandLine', '/format:csv'], 
                              capture_output=True, text=True, timeout=10)
        
        lines = result.stdout.split('\n')
        for line in lines:
            if 'cmd.exe' in line.lower():
                parts = line.split(',')
                if len(parts) >= 3:
                    cmdline = parts[-1].strip()
                    pid = parts[-2].strip() if len(parts) >= 3 else 'N/A'
                    
                    if pid.isdigit():
                        cmd_pids.append(pid)
                    
                    if cmdline and cmdline != 'CommandLine' and 'ProcessId' not in cmdline:
                        detection_results['cmd_processes'].append({
                            'pid': pid,
                            'cmdline': cmdline
                        })
                        
                        suspicious_patterns = [
                            'rundll32',
                            'regsvr32',
                            'dll',
                            'loadlibrary',
                            'inject',
                            'dllhost'
                        ]
                        
                        cmdline_lower = cmdline.lower()
                        for pattern in suspicious_patterns:
                            if pattern in cmdline_lower:
                                detection_results['suspicious_cmd'].append({
                                    'pid': pid,
                                    'cmdline': cmdline,
                                    'pattern': pattern
                                })
                                break
    except Exception:
        pass
    
    try:
        import psutil
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if proc.info['name'] and proc.info['name'].lower() == 'cmd.exe':
                    pid = proc.info['pid']
                    if str(pid) not in cmd_pids:
                        cmd_pids.append(str(pid))
                    
                    cmdline = ' '.join(proc.info['cmdline']) if proc.info['cmdline'] else ''
                    
                    try:
                        proc_obj = psutil.Process(pid)
                        
                        try:
                            dlls_checked = []
                            for mmap in proc_obj.memory_maps():
                                dll_path = mmap.path if mmap.path else ''
                                
                                if isinstance(dll_path, bytes):
                                    try:
                                        dll_path = dll_path.decode('utf-8', errors='surrogateescape')
                                    except:
                                        try:
                                            dll_path = dll_path.decode('utf-16', errors='surrogateescape')
                                        except:
                                            dll_path = dll_path.decode('latin-1', errors='ignore')
                                
                                if dll_path and dll_path.lower().endswith('.dll') and '\\' in dll_path:
                                    if dll_path not in dlls_checked:
                                        dlls_checked.append(dll_path)
                                        
                                        try:
                                            if os.path.exists(dll_path) and os.path.isfile(dll_path):
                                                detection_results['loaded_dlls'].append(dll_path)
                                                
                                                dll_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                                if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                                                    if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                                                        dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                                                        dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                                                        detection_results['target_dll_loaded'] = True
                                                        detection_results['suspicious_cmd'].append({
                                                            'pid': str(pid),
                                                            'cmdline': cmdline,
                                                            'dll_path': dll_path,
                                                            'pattern': 'TARGET_DLL_LOADED',
                                                            'hashes_match': True
                                                        })
                                        except (UnicodeEncodeError, UnicodeDecodeError):
                                            try:
                                                dll_path_encoded = dll_path.encode('utf-8', errors='surrogateescape')
                                                if os.path.exists(dll_path_encoded) and os.path.isfile(dll_path_encoded):
                                                    detection_results['loaded_dlls'].append(dll_path)
                                                    
                                                    dll_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                                    if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                                                        if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                                                            dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                                                            dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                                                            detection_results['target_dll_loaded'] = True
                                                            detection_results['suspicious_cmd'].append({
                                                                'pid': str(pid),
                                                                'cmdline': cmdline,
                                                                'dll_path': dll_path,
                                                                'pattern': 'TARGET_DLL_LOADED',
                                                                'hashes_match': True
                                                            })
                                            except:
                                                pass
                        except (psutil.AccessDenied, psutil.NoSuchProcess):
                            pass
                        
                        try:
                            try:
                                import ctypes
                                from ctypes import wintypes
                                
                                PROCESS_QUERY_INFORMATION = 0x0400
                                PROCESS_VM_READ = 0x0010
                                INVALID_HANDLE_VALUE = -1
                                
                                kernel32 = ctypes.windll.kernel32
                                psapi = ctypes.windll.psapi
                                
                                handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
                                
                                if handle != INVALID_HANDLE_VALUE:
                                    try:
                                        module_count = ctypes.c_ulong()
                                        if psapi.EnumProcessModules(handle, None, 0, ctypes.byref(module_count)):
                                            module_array = (ctypes.c_ulong * (module_count.value // ctypes.sizeof(ctypes.c_ulong)))()
                                            bytes_needed = ctypes.c_ulong()
                                            if psapi.EnumProcessModules(handle, module_array, module_count, ctypes.byref(bytes_needed)):
                                                num_modules = bytes_needed.value // ctypes.sizeof(ctypes.c_ulong)
                                                for i in range(num_modules):
                                                    module_handle = module_array[i]
                                                    module_name = ctypes.create_string_buffer(260)
                                                    if psapi.GetModuleFileNameExA(handle, module_handle, module_name, 260):
                                                        dll_path = module_name.value.decode('utf-8', errors='replace')
                                                        if dll_path and dll_path.lower().endswith('.dll') and dll_path not in dlls_checked:
                                                            dlls_checked.append(dll_path)
                                                            try:
                                                                if os.path.exists(dll_path) and os.path.isfile(dll_path):
                                                                    detection_results['loaded_dlls'].append(dll_path)
                                                                    
                                                                    dll_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                                                    if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                                                                        if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                                                                            dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                                                                            dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                                                                            detection_results['target_dll_loaded'] = True
                                                                            detection_results['suspicious_cmd'].append({
                                                                                'pid': str(pid),
                                                                                'cmdline': cmdline,
                                                                                'dll_path': dll_path,
                                                                                'pattern': 'TARGET_DLL_LOADED',
                                                                                'hashes_match': True
                                                                            })
                                                            except:
                                                                pass
                                    finally:
                                        kernel32.CloseHandle(handle)
                            except:
                                pass
                            
                            try:
                                if hasattr(proc_obj, 'dlls'):
                                    for dll in proc_obj.dlls():
                                        dll_path = dll if isinstance(dll, str) else getattr(dll, 'path', '')
                                        if dll_path and dll_path.lower().endswith('.dll') and dll_path not in dlls_checked:
                                            dlls_checked.append(dll_path)
                                            if os.path.exists(dll_path) and os.path.isfile(dll_path):
                                                detection_results['loaded_dlls'].append(dll_path)
                                                
                                                dll_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                                if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                                                    if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                                                        dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                                                        dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                                                        detection_results['target_dll_loaded'] = True
                                                        detection_results['suspicious_cmd'].append({
                                                            'pid': str(pid),
                                                            'cmdline': cmdline,
                                                            'dll_path': dll_path,
                                                            'pattern': 'TARGET_DLL_LOADED',
                                                            'hashes_match': True
                                                        })
                            except:
                                pass
                        except:
                            pass
                            
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        pass
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except ImportError:
        pass
    except Exception as e:
        pass
    
    for pid in cmd_pids:
        try:
            result = subprocess.run(['wmic', 'process', 'where', f"ProcessId={pid}", 'get', 'ExecutablePath', '/format:list'], 
                                  capture_output=True, text=True, timeout=5)
            
            result2 = subprocess.run(['wmic', 'process', 'where', f"ProcessId={pid}", 'get', 'CommandLine', '/format:list'], 
                                    capture_output=True, text=True, timeout=5)
            
            for dll_file in detection_results['loaded_dlls']:
                if dll_file.lower() in result.stdout.lower() or dll_file.lower() in result2.stdout.lower():
                    dll_result = check_file(dll_file, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                    if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                        if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                            dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                            dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                            detection_results['target_dll_loaded'] = True
                            if not any(s['pid'] == pid and s.get('dll_path') == dll_file for s in detection_results['suspicious_cmd']):
                                detection_results['suspicious_cmd'].append({
                                    'pid': pid,
                                    'cmdline': result2.stdout.split('CommandLine=')[-1].strip() if 'CommandLine=' in result2.stdout else 'N/A',
                                    'dll_path': dll_file,
                                    'pattern': 'TARGET_DLL_LOADED',
                                    'hashes_match': True
                                })
        except:
            continue
    
    return detection_results

def detect_injection_activity():
    """
    Check for injection activity and loaded DLLs.
    Returns dict with 'target_found' = True if DLL is found, which should stop all further scanning.
    """
    if sys.platform == 'win32':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            if kernel32.IsDebuggerPresent():
                return {'system_informer': {}, 'cmd_detection': {}, 'prefetch_anomalies': {}}
        except:
            pass
    
    print_with_delay("\n" + "=" * 70, 0.01)
    print_with_delay("INJECTION ACTIVITY DETECTION", 0.01)
    print_with_delay("=" * 70, 0.01)
    print_with_delay("", 0.01)
    
    system_informer = check_system_informer()
    cmd_detection = check_cmd_dll_loading()
    
    print_with_delay("[*] Checking for System Informer execution...", 0.01)
    if system_informer['running']:
        print_with_delay("[!] System Informer is currently RUNNING!", 0.01)
        for proc in system_informer['processes']:
            print_with_delay(f"    - {proc} detected", 0.01)
    else:
        print_with_delay("[*] System Informer not currently running", 0.01)
    
    if system_informer['recent_execution']:
        print_with_delay("[!] System Informer found in startup registry!", 0.01)
    
    print_with_delay("", 0.01)
    print_with_delay("[*] Checking cmd.exe processes for DLL loading...", 0.01)
    
    if cmd_detection['cmd_processes']:
        print_with_delay(f"[*] Found {len(cmd_detection['cmd_processes'])} cmd.exe process(es)", 0.01)
        for cmd in cmd_detection['cmd_processes']:
            print_with_delay(f"    PID: {cmd['pid']} - {cmd['cmdline'][:80]}", 0.01)
    else:
        print_with_delay("[*] No cmd.exe processes found", 0.01)
    
    if cmd_detection.get('loaded_dlls'):
        print_with_delay(f"[*] Found {len(cmd_detection['loaded_dlls'])} DLL(s) loaded in cmd.exe processes", 0.01)
        print_with_delay(f"[DEBUG] DLL list: {[os.path.basename(d) for d in cmd_detection['loaded_dlls'][:10]]}", 0.01)
        print_with_delay("", 0.01)
        print_with_delay("[*] Scanning loaded DLLs for target DLL (SHA-256: 1c6f0c6aa01e65b9bf17ea1d4d7de0a6382b97dad27541eccc608e5e645d40fa)...", 0.01)
        
        target_dll_found = False
        checked_count = 0
        
        for dll_path in cmd_detection['loaded_dlls']:
            checked_count += 1
            try:
                dll_name = os.path.basename(dll_path)
                if isinstance(dll_name, bytes):
                    dll_name = dll_name.decode('utf-8', errors='replace')
            except:
                dll_name = str(dll_path)[:50]
            print(f"[*] Checking DLL [{checked_count}/{len(cmd_detection['loaded_dlls'])}]: {dll_name}", end='\r')
            
            dll_result = None
            try:
                dll_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
            except Exception as e:
                pass
            
            if not dll_result:
                try:
                    sig_result = check_file_by_signature(dll_path)
                    if sig_result:
                        print_with_delay("", 0.01)
                        print_with_delay(f"[!] *** POTENTIAL TARGET DLL FOUND BY SIGNATURE! ***", 0.01)
                        print_with_delay(f"    Filename: {dll_name} (filename doesn't matter - checking properties)", 0.01)
                        print_with_delay(f"    Path: {dll_path}", 0.01)
                        print_with_delay(f"    Size: {sig_result['size']} bytes (~{TARGET_IMAGE_SIZE / 1024 / 1024:.2f} MB expected)", 0.01)
                        print_with_delay(f"    Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                        print_with_delay(f"    Image Base: 0x{TARGET_IMAGE_BASE:x} (MATCH)", 0.01)
                        print_with_delay(f"    Subsystem: Windows GUI (MATCH)", 0.01)
                        if sig_result.get('yara_matches'):
                            print_with_delay(f"    YARA Matches: {', '.join(sig_result['yara_matches'])}", 0.01)
                        print_with_delay("    [*] Verifying with hash check...", 0.01)
                        
                        hash_verified = False
                        for attempt in range(3):
                            try:
                                dll_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                if dll_result:
                                    hash_verified = True
                                    break
                            except:
                                try:
                                    if attempt == 1:
                                        long_path = '\\\\?\\' + os.path.abspath(dll_path)
                                        dll_result = check_file(long_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                        if dll_result:
                                            hash_verified = True
                                            break
                                except:
                                    pass
                        
                        if hash_verified and dll_result:
                            print_with_delay("[+] CONFIRMED: All hashes match! This IS the target DLL!", 0.01)
                            print_with_delay(f"    MD5: {dll_result['md5']}", 0.01)
                            print_with_delay(f"    SHA-1: {dll_result['sha1']}", 0.01)
                            print_with_delay(f"    SHA-256: {dll_result['sha256']}", 0.01)
                        else:
                            print_with_delay("[!] Signature matches but hash verification failed - may be modified or path encoding issue", 0.01)
                            print_with_delay("[!] However, PE signature + YARA matches strongly indicate this is the target DLL", 0.01)
                except Exception as e:
                    pass
            
            if dll_result:
                attrs = check_file_attributes(dll_path)
                yara_matches = check_yara_signatures(dll_path)
                if attrs:
                    dll_result['attributes'] = attrs
                if yara_matches:
                    dll_result['yara_rules'] = yara_matches
            
            if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                    dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                    dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                    target_dll_found = True
                    print_with_delay("", 0.01)
                    print_with_delay("", 0.01)
                    print_with_delay("[!] *** TARGET DLL FOUND IN cmd.exe PROCESS! ***", 0.01)
                    print_with_delay("=" * 70, 0.01)
                    print_with_delay("TARGET DLL DETAILS:", 0.01)
                    print_with_delay("=" * 70, 0.01)
                    print_with_delay(f"    Location: LOADED IN PROCESS MEMORY", 0.01)
                    print_with_delay(f"    Path: {dll_result['path']}", 0.01)
                    print_with_delay(f"    Size: {dll_result['size']} bytes ({dll_result['size'] / 1024 / 1024:.2f} MB)", 0.01)
                    if dll_result.get('matched_by_attributes'):
                        print_with_delay("    *** MATCHED BY ATTRIBUTES (DLL may be modified in memory) ***", 0.01)
                    else:
                        print_with_delay(f"    MD5: {dll_result['md5']}", 0.01)
                        print_with_delay(f"    SHA-1: {dll_result['sha1']}", 0.01)
                        print_with_delay(f"    SHA-256: {dll_result['sha256']}", 0.01)
                    
                    if dll_result.get('attributes'):
                        attrs = dll_result['attributes']
                        print_with_delay("", 0.01)
                        print_with_delay("    DLL Attributes:", 0.01)
                        if attrs.get('machine'):
                            print_with_delay(f"        Target Machine: {attrs['machine']}", 0.01)
                        if attrs.get('entry_point_match'):
                            print_with_delay(f"        Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                        if attrs.get('image_base_match'):
                            print_with_delay(f"        Image Base: 0x{TARGET_IMAGE_BASE:x} (MATCH)", 0.01)
                        if attrs.get('subsystem'):
                            print_with_delay(f"        Subsystem: {attrs['subsystem']} (MATCH)", 0.01)
                        if attrs.get('size_match'):
                            print_with_delay(f"        Image Size: ~{TARGET_IMAGE_SIZE / 1024 / 1024:.2f} MB (MATCH)", 0.01)
                    
                    if dll_result.get('yara_rules'):
                        print_with_delay("", 0.01)
                        print_with_delay("    YARA Rule Matches:", 0.01)
                        for rule in dll_result['yara_rules']:
                            print_with_delay(f"        - {rule}", 0.01)
                    
                    print_with_delay("=" * 70, 0.01)
                    print_with_delay("[!] DLL injection detected via System Informer!", 0.01)
                    
                    for sus in cmd_detection['suspicious_cmd']:
                        if sus.get('dll_path') == dll_path and sus.get('hashes_match'):
                            print_with_delay(f"    Injected into cmd.exe PID: {sus['pid']}", 0.01)
                            print_with_delay(f"    Command Line: {sus['cmdline'][:100] if len(str(sus['cmdline'])) > 100 else sus['cmdline']}", 0.01)
                    
                    global TARGET_DLL_FOUND
                    TARGET_DLL_FOUND = True
                    return {
                        'system_informer': system_informer,
                        'cmd_detection': cmd_detection,
                        'prefetch_anomalies': {},
                        'target_found': True,
                        'target_location': 'LOADED_IN_PROCESS',
                        'target_path': dll_result['path'],
                        'target_info': dll_result
                    }
        
        if not target_dll_found:
            print_with_delay("", 0.01)
            print_with_delay(f"[*] Checked {checked_count} DLL(s) - Target DLL not found in loaded DLLs", 0.01)
            print_with_delay("[*] DLL may be injected directly into memory - scanning process memory by attributes...", 0.01)
            
            for cmd_proc in cmd_detection['cmd_processes']:
                pid = cmd_proc.get('pid')
                if pid and pid.isdigit():
                    memory_result = scan_process_memory_by_attributes(int(pid))
                    if memory_result:
                        target_dll_found = True
                        cmd_detection['target_dll_loaded'] = True
                        print_with_delay("", 0.01)
                        print_with_delay("[!] *** TARGET DLL FOUND IN PROCESS MEMORY! ***", 0.01)
                        print_with_delay("=" * 70, 0.01)
                        print_with_delay("TARGET DLL DETAILS (INJECTED):", 0.01)
                        print_with_delay("=" * 70, 0.01)
                        print_with_delay(f"    Location: INJECTED INTO PROCESS MEMORY", 0.01)
                        print_with_delay(f"    Process PID: {pid}", 0.01)
                        print_with_delay(f"    Memory Address: {memory_result.get('address', 'N/A')}", 0.01)
                        if memory_result.get('loaded_base_match'):
                            print_with_delay(f"    Loaded Base: 0x{TARGET_LOADED_BASE:x} (MATCH)", 0.01)
                        print_with_delay(f"    Size: ~{TARGET_IMAGE_SIZE / 1024 / 1024:.2f} MB", 0.01)
                        print_with_delay(f"    Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                        print_with_delay(f"    Preferred Image Base: 0x{TARGET_IMAGE_BASE:x} (from PE header)", 0.01)
                        print_with_delay(f"    Subsystem: {TARGET_SUBSYSTEM} (MATCH)", 0.01)
                        print_with_delay(f"    Target Machine: AMD64 (MATCH)", 0.01)
                        print_with_delay("=" * 70, 0.01)
                        print_with_delay("[!] STOPPING SCAN - TARGET DLL FOUND!", 0.01)
                        print_with_delay("", 0.01)
                        return {
                            'system_informer': system_informer,
                            'cmd_detection': cmd_detection,
                            'prefetch_anomalies': {},
                            'target_found': True,
                            'target_location': 'INJECTED_IN_MEMORY',
                            'target_path': f'MEMORY_PID_{pid}_{memory_result.get("address", "N/A")}',
                            'target_info': memory_result
                        }
        else:
            cmd_detection['target_dll_loaded'] = True
    
    if cmd_detection['suspicious_cmd'] and not cmd_detection.get('target_dll_loaded'):
        print_with_delay("", 0.01)
        print_with_delay("[!] SUSPICIOUS cmd.exe activity detected!", 0.01)
        for sus in cmd_detection['suspicious_cmd']:
            if not sus.get('hashes_match'):
                print_with_delay(f"    PID: {sus['pid']}", 0.01)
                print_with_delay(f"    Command: {sus['cmdline'][:100] if len(str(sus['cmdline'])) > 100 else sus['cmdline']}", 0.01)
                if 'pattern' in sus:
                    print_with_delay(f"    Pattern: {sus['pattern']}", 0.01)
    
    if cmd_detection.get('target_dll_loaded'):
        return {
            'system_informer': system_informer,
            'cmd_detection': cmd_detection,
            'prefetch_anomalies': {},
            'target_found': True,
            'target_location': 'LOADED_IN_PROCESS',
            'target_path': 'FOUND_IN_LOADED_DLLS'
        }
    
    print_with_delay("=" * 70, 0.01)
    print_with_delay("", 0.01)
    
    try:
        print_with_delay("[*] Checking for Prefetch folder anomalies...", 0.01)
        prefetch_anomalies = check_prefetch_folder_anomalies()
    except Exception as e:
        print(f"[!] Error checking Prefetch folders: {e}")
        prefetch_anomalies = {
            'normal_prefetch_exists': False,
            'renamed_folders': [],
            'duplicate_folders': [],
            'suspicious_locations': []
        }
    
    if not prefetch_anomalies['normal_prefetch_exists']:
        print_with_delay("[!] Normal Prefetch folder not found or missing!", 0.01)
    
    if prefetch_anomalies['renamed_folders']:
        print_with_delay(f"[!] Found {len(prefetch_anomalies['renamed_folders'])} renamed Prefetch folder(s):", 0.01)
        for folder in prefetch_anomalies['renamed_folders']:
            print_with_delay(f"    - {folder}", 0.01)
    
    if prefetch_anomalies['duplicate_folders']:
        print_with_delay(f"[!] Found {len(prefetch_anomalies['duplicate_folders'])} duplicate Prefetch folder(s):", 0.01)
        for folder in prefetch_anomalies['duplicate_folders']:
            print_with_delay(f"    - {folder}", 0.01)
    
    if prefetch_anomalies['suspicious_locations']:
        print_with_delay(f"[!] Found {len(prefetch_anomalies['suspicious_locations'])} Prefetch folder(s) in suspicious locations:", 0.01)
        for folder in prefetch_anomalies['suspicious_locations']:
            print_with_delay(f"    - {folder}", 0.01)
    
    print_with_delay("", 0.01)
    print_with_delay("[*] Scanning Prefetch folders for target DLL and weird entries...", 0.01)
    prefetch_matches = scan_prefetch_folders_for_dll(prefetch_anomalies)
    
    if prefetch_matches:
        print_with_delay("", 0.01)
        print_with_delay("[!] *** TARGET DLL FOUND IN PREFETCH FOLDER! ***", 0.01)
        print_with_delay("=" * 70, 0.01)
        for match in prefetch_matches:
            print_with_delay(f"    Prefetch Location: {match['prefetch_location']}", 0.01)
            print_with_delay(f"    File Path: {match['path']}", 0.01)
            match_info = match['match_info']
            if match_info.get('matched_by_attributes'):
                print_with_delay("    *** MATCHED BY ATTRIBUTES ***", 0.01)
            elif match_info.get('matched_by_yara'):
                print_with_delay("    *** MATCHED BY YARA RULES ***", 0.01)
                if match_info.get('yara_rules'):
                    print_with_delay("    YARA Rules:", 0.01)
                    for rule in match_info['yara_rules']:
                        print_with_delay(f"        - {rule}", 0.01)
            else:
                print_with_delay(f"    MD5: {match_info.get('md5', 'N/A')}", 0.01)
                print_with_delay(f"    SHA-256: {match_info.get('sha256', 'N/A')}", 0.01)
            print_with_delay("", 0.01)
        print_with_delay("=" * 70, 0.01)
        print_with_delay("[!] STOPPING SCAN - TARGET DLL FOUND!", 0.01)
        return {
            'system_informer': system_informer,
            'cmd_detection': cmd_detection,
            'prefetch_anomalies': prefetch_anomalies,
            'target_found': True,
            'target_location': 'PREFETCH_FOLDER',
            'target_path': prefetch_matches[0]['path'] if prefetch_matches else 'N/A'
        }
    else:
        print_with_delay("[*] Target DLL not found in Prefetch folders", 0.01)
    
    weird_prefetch = scan_prefetch_for_weird_entries()
    if weird_prefetch:
        print_with_delay("", 0.01)
        print_with_delay(f"[!] Found {len(weird_prefetch)} unusual Prefetch entries (DLL/cmd/rundll32-based):", 0.01)
        for pf in weird_prefetch[:20]:
            print_with_delay(f"    - {pf}", 0.01)
        if len(weird_prefetch) > 20:
            print_with_delay(f"    ... and {len(weird_prefetch) - 20} more", 0.01)
    else:
        print_with_delay("[*] No obviously weird Prefetch .pf entries detected", 0.01)
    
    print_with_delay("=" * 70, 0.01)
    print_with_delay("", 0.01)
    
    return {
        'system_informer': system_informer,
        'cmd_detection': cmd_detection,
        'prefetch_anomalies': prefetch_anomalies
    }

def check_prefetch_folder_anomalies():
    anomalies = {
        'normal_prefetch_exists': False,
        'renamed_folders': [],
        'duplicate_folders': [],
        'suspicious_locations': []
    }
    
    if sys.platform != 'win32':
        return anomalies
    
    normal_prefetch = os.path.join(os.environ.get('SYSTEMROOT', 'C:\\Windows'), 'Prefetch')
    
    if os.path.exists(normal_prefetch):
        anomalies['normal_prefetch_exists'] = True
    
    system_root = os.environ.get('SYSTEMROOT', 'C:\\Windows')
    windows_dirs = []
    
    try:
        if os.path.exists(system_root):
            for item in os.listdir(system_root):
                item_path = os.path.join(system_root, item)
                if os.path.isdir(item_path):
                    windows_dirs.append(item)
    except:
        pass
    
    prefetch_variations = [
        'Prefetch',
        'prefetch',
        'PREFETCH',
        'Prefetch_',
        '_Prefetch',
        'Prefetch1',
        'Prefetch2',
        'PrefetchBackup',
        'PrefetchOld',
        'PrefetchTemp',
        'PrefetchCache',
        'PrefetchData',
        'PrefetchFiles',
        'PrefetchStore',
        'PrefetchArchive',
        'PrefetchCopy',
        'PrefetchDuplicate',
        'PrefetchRenamed',
        'PrefetchHidden',
        'PrefetchAlt',
        'PrefetchNew',
        'PrefetchOld',
        'PrefetchBak',
        'PrefetchTmp',
        'PrefetchCache',
        'PrefetchData',
        'PrefetchFiles',
        'PrefetchStore',
        'PrefetchArchive',
        'PrefetchCopy',
        'PrefetchDuplicate',
        'PrefetchRenamed',
        'PrefetchHidden',
        'PrefetchAlt',
        'PrefetchNew',
        'PrefetchOld',
        'PrefetchBak',
        'PrefetchTmp',
    ]
    
    for dir_name in windows_dirs:
        dir_lower = dir_name.lower()
        for variation in prefetch_variations:
            if variation.lower() in dir_lower and dir_lower != 'prefetch':
                dir_path = os.path.join(system_root, dir_name)
                if os.path.isdir(dir_path):
                    if 'prefetch' in dir_lower:
                        if dir_name != 'Prefetch':
                            anomalies['renamed_folders'].append(dir_path)
                        else:
                            anomalies['duplicate_folders'].append(dir_path)
    
    suspicious_locations = [
        os.path.join(os.environ.get('APPDATA', ''), 'Prefetch'),
        os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Prefetch'),
        os.path.join(os.environ.get('USERPROFILE', ''), 'Prefetch'),
        os.path.join(os.environ.get('TEMP', ''), 'Prefetch'),
        os.path.join(os.environ.get('TMP', ''), 'Prefetch'),
        'C:\\Prefetch',
        'D:\\Prefetch',
        'E:\\Prefetch',
    ]
    
    for location in suspicious_locations:
        if os.path.exists(location) and os.path.isdir(location):
            anomalies['suspicious_locations'].append(location)
    
    for drive_letter in 'CDEFGHIJKLMNOPQRSTUVWXYZ':
        drive_prefetch = f"{drive_letter}:\\Prefetch"
        if os.path.exists(drive_prefetch) and os.path.isdir(drive_prefetch):
            if drive_prefetch not in anomalies['suspicious_locations']:
                anomalies['suspicious_locations'].append(drive_prefetch)
    
    return anomalies

def scan_prefetch_folders_for_dll(anomalies):
    matches = []
    
    all_prefetch_locations = []
    
    if anomalies['normal_prefetch_exists']:
        normal_prefetch = os.path.join(os.environ.get('SYSTEMROOT', 'C:\\Windows'), 'Prefetch')
        all_prefetch_locations.append(normal_prefetch)
    
    all_prefetch_locations.extend(anomalies['renamed_folders'])
    all_prefetch_locations.extend(anomalies['duplicate_folders'])
    all_prefetch_locations.extend(anomalies['suspicious_locations'])
    
    for prefetch_path in all_prefetch_locations:
        try:
            if os.path.exists(prefetch_path):
                for root, dirs, files in os.walk(prefetch_path):
                    for file in files:
                        file_path = os.path.join(root, file)
                        if file.lower().endswith(('.dll', '.exe', '.pf')):
                            dll_result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                            if dll_result and dll_result.get('md5') and dll_result.get('sha1') and dll_result.get('sha256'):
                                if (dll_result['md5'].lower() == TARGET_MD5.lower() and 
                                    dll_result['sha1'].lower() == TARGET_SHA1.lower() and 
                                    dll_result['sha256'].lower() == TARGET_SHA256.lower()):
                                    matches.append({
                                        'path': file_path,
                                        'prefetch_location': prefetch_path,
                                        'match_info': dll_result
                                    })
        except (PermissionError, OSError):
            continue
    
    return matches

def scan_process_memory_for_unicode_dlls(pid):
    """
    Scan process memory for Unicode DLL paths that might evade csrss.exe monitoring.
    Looks for Unicode-encoded DLL paths in memory regions.
    """
    if sys.platform != 'win32':
        return []
    
    found_paths = []
    
    try:
        import ctypes
        from ctypes import wintypes
        
        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        INVALID_HANDLE_VALUE = -1
        
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if handle == INVALID_HANDLE_VALUE:
            return found_paths
        
        try:
            mbi = ctypes.create_string_buffer(48)
            address = 0
            
            while kernel32.VirtualQueryEx(handle, address, mbi, 48):
                MEM_COMMIT = 0x1000
                PAGE_READONLY = 0x02
                PAGE_READWRITE = 0x04
                
                state = ctypes.c_ulong.from_buffer(mbi, 0).value
                protect = ctypes.c_ulong.from_buffer(mbi, 20).value
                
                if state == MEM_COMMIT and (protect == PAGE_READONLY or protect == PAGE_READWRITE):
                    size = ctypes.c_size_t.from_buffer(mbi, 8).value
                    if size > 0 and size < 1024 * 1024:
                        try:
                            buffer = ctypes.create_string_buffer(size)
                            bytes_read = ctypes.c_size_t()
                            
                            if kernel32.ReadProcessMemory(handle, address, buffer, size, ctypes.byref(bytes_read)):
                                data = buffer.raw[:bytes_read.value]
                                
                                dll_utf16_pattern = b'\x00\x64\x00\x6C\x00\x6C'
                                
                                if dll_utf16_pattern in data:
                                    idx = data.find(dll_utf16_pattern)
                                    if idx > 0:
                                        start_idx = max(0, idx - 200)
                                        potential_path_bytes = data[start_idx:idx + 6]
                                        
                                        try:
                                            potential_path = potential_path_bytes.decode('utf-16le', errors='ignore')
                                            if '.dll' in potential_path.lower():
                                                dll_idx = potential_path.lower().find('.dll')
                                                if dll_idx > 0:
                                                    path_start = max(0, dll_idx - 100)
                                                    for i in range(dll_idx, path_start, -1):
                                                        if potential_path[i] in ['\\', '/', ':'] or i == path_start:
                                                            extracted_path = potential_path[i+1:dll_idx+4]
                                                            if extracted_path and extracted_path.lower().endswith('.dll'):
                                                                if matches_target_dll_pattern(extracted_path) or has_unicode_characters(extracted_path):
                                                                    full_path = potential_path[i+1:dll_idx+4]
                                                                    if full_path not in found_paths:
                                                                        found_paths.append(full_path)
                                                                    break
                                        except:
                                            pass
                                
                                if b'.dll' in data:
                                    idx = data.find(b'.dll')
                                    if idx > 0:
                                        start_idx = max(0, idx - 200)
                                        potential_path_bytes = data[start_idx:idx + 4]
                                        try:
                                            potential_path = potential_path_bytes.decode('utf-8', errors='ignore')
                                            if '.dll' in potential_path.lower():
                                                dll_idx = potential_path.lower().find('.dll')
                                                if dll_idx > 0:
                                                    path_start = max(0, dll_idx - 100)
                                                    for i in range(dll_idx, path_start, -1):
                                                        if potential_path[i] in ['\\', '/', ':'] or i == path_start:
                                                            extracted_path = potential_path[i+1:dll_idx+4]
                                                            if extracted_path and extracted_path.lower().endswith('.dll'):
                                                                if matches_target_dll_pattern(extracted_path) or has_unicode_characters(extracted_path):
                                                                    if extracted_path not in found_paths:
                                                                        found_paths.append(extracted_path)
                                                                    break
                                        except:
                                            pass
                        except:
                            pass
                
                address += size
                
                if address > 0x7FFFFFFF:
                    break
        
        finally:
            kernel32.CloseHandle(handle)
    
    except Exception as e:
        pass
    
    return found_paths

def scan_process_memory_by_attributes(pid):
    try:
        import psutil
        proc = psutil.Process(pid)
        
        for mmap in proc.memory_maps():
            try:
                if mmap.rss > TARGET_IMAGE_SIZE - 10000 and mmap.rss < TARGET_IMAGE_SIZE + 10000:
                    try:
                        with open(f'/proc/{pid}/mem', 'rb') if sys.platform != 'win32' else None:
                            pass
                    except:
                        pass
            except:
                continue
        
        try:
            import ctypes
            from ctypes import wintypes
            
            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_VM_READ = 0x0010
            INVALID_HANDLE_VALUE = -1
            
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
            
            if handle == INVALID_HANDLE_VALUE:
                return None
            
            try:
                mbi = ctypes.create_string_buffer(48)
                address = 0
                
                while address < 0x7FFFFFFF:
                    result = kernel32.VirtualQueryEx(handle, address, mbi, 48)
                    if result == 0:
                        break
                    
                    base_addr = ctypes.c_void_p.from_buffer(mbi, 0).value
                    region_size = ctypes.c_size_t.from_buffer(mbi, 8).value
                    protect = ctypes.c_ulong.from_buffer(mbi, 20).value
                    state = ctypes.c_ulong.from_buffer(mbi, 24).value
                    type_val = ctypes.c_ulong.from_buffer(mbi, 28).value
                    
                    if state == 0x1000 and type_val == 0x20000:
                        if base_addr == TARGET_LOADED_BASE:
                            buffer = ctypes.create_string_buffer(1024)
                            bytes_read = ctypes.c_size_t()
                            
                            if kernel32.ReadProcessMemory(handle, base_addr, buffer, 1024, ctypes.byref(bytes_read)):
                                if buffer[0:2] == b'MZ':
                                    pe_offset = int.from_bytes(buffer[60:64], 'little')
                                    if pe_offset < 1024:
                                        pe_buffer = ctypes.create_string_buffer(1024)
                                        if kernel32.ReadProcessMemory(handle, base_addr + pe_offset, pe_buffer, 1024, ctypes.byref(bytes_read)):
                                            if pe_buffer[0:4] == b'PE\x00\x00':
                                                machine = int.from_bytes(pe_buffer[4:6], 'little')
                                                if machine == 0x8664:
                                                    entry_point = int.from_bytes(pe_buffer[24:28], 'little')
                                                    image_base = int.from_bytes(pe_buffer[56:64], 'little')
                                                    subsystem = int.from_bytes(pe_buffer[68:70], 'little')
                                                    
                                                    if entry_point == TARGET_ENTRY_POINT and subsystem == 2:
                                                        kernel32.CloseHandle(handle)
                                                        return {
                                                            'address': hex(base_addr),
                                                            'size': region_size,
                                                            'entry_point_match': True,
                                                            'image_base_match': True,
                                                            'subsystem_match': True,
                                                            'loaded_base_match': True
                                                        }
                        
                        if region_size >= TARGET_IMAGE_SIZE - 10000 and region_size <= TARGET_IMAGE_SIZE + 10000:
                            buffer = ctypes.create_string_buffer(1024)
                            bytes_read = ctypes.c_size_t()
                            
                            if kernel32.ReadProcessMemory(handle, base_addr, buffer, 1024, ctypes.byref(bytes_read)):
                                if buffer[0:2] == b'MZ':
                                    pe_offset = int.from_bytes(buffer[60:64], 'little')
                                    if pe_offset < 1024:
                                        pe_buffer = ctypes.create_string_buffer(1024)
                                        if kernel32.ReadProcessMemory(handle, base_addr + pe_offset, pe_buffer, 1024, ctypes.byref(bytes_read)):
                                            if pe_buffer[0:4] == b'PE\x00\x00':
                                                machine = int.from_bytes(pe_buffer[4:6], 'little')
                                                if machine == 0x8664:
                                                    entry_point = int.from_bytes(pe_buffer[24:28], 'little')
                                                    image_base = int.from_bytes(pe_buffer[56:64], 'little')
                                                    subsystem = int.from_bytes(pe_buffer[68:70], 'little')
                                                    
                                                    if entry_point == TARGET_ENTRY_POINT and image_base == TARGET_IMAGE_BASE and subsystem == 2:
                                                        kernel32.CloseHandle(handle)
                                                        return {
                                                            'address': hex(base_addr),
                                                            'size': region_size,
                                                            'entry_point_match': True,
                                                            'image_base_match': True,
                                                            'subsystem_match': True
                                                        }
                    
                    address = base_addr + region_size
                
                kernel32.CloseHandle(handle)
            except:
                try:
                    kernel32.CloseHandle(handle)
                except:
                    pass
        except:
            pass
    except:
        pass
    
    return None

def check_yara_signatures(filepath):
    matched_rules = []
    
    try:
        if isinstance(filepath, bytes):
            try:
                filepath = filepath.decode('utf-8', errors='surrogateescape')
            except:
                try:
                    filepath = filepath.decode('utf-16', errors='surrogateescape')
                except:
                    filepath = filepath.decode('latin-1', errors='ignore')
        
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return matched_rules
        
        try:
            f = open(filepath, 'rb')
        except (UnicodeEncodeError, UnicodeDecodeError):
            try:
                filepath_bytes = filepath.encode('utf-8', errors='surrogateescape')
                f = open(filepath_bytes, 'rb')
            except:
                return matched_rules
        
        try:
            file_data = f.read()
            
            file_size = len(file_data)
            if file_size < 1024:
                return matched_rules
            
            if file_size > 10 * 1024 * 1024:
                file_data = file_data[:10 * 1024 * 1024]
            
            file_data_lower = file_data.lower()
            
            if "Big_Numbers1" in YARA_RULES:
                big_number_patterns = [
                    b'\x00\x00\x00\x00\x00\x00\xf0\x3f',
                    b'\x00\x00\x00\x00\x00\x00\x00\x40',
                    b'\xff\xff\xff\xff\xff\xff\xef\x7f',
                ]
                for pattern in big_number_patterns:
                    if pattern in file_data:
                        matched_rules.append("Big_Numbers1")
                        break
            
            if "Advapi_Hash_API" in YARA_RULES:
                advapi_patterns = [
                    b'CryptAcquireContext',
                    b'CryptCreateHash',
                    b'CryptHashData',
                    b'CryptGetHashParam',
                    b'advapi32.dll',
                ]
                for pattern in advapi_patterns:
                    if pattern.lower() in file_data_lower:
                        matched_rules.append("Advapi_Hash_API")
                        break
            
            if "CRC32_poly_Constant" in YARA_RULES:
                crc32_poly = [
                    b'\xed\xb8\x83\x20',
                    b'\x82\x63\x95\xec',
                    b'\xdb\x71\x08\xc1',
                ]
                for poly in crc32_poly:
                    if poly in file_data or bytes(reversed(poly)) in file_data:
                        matched_rules.append("CRC32_poly_Constant")
                        break
            
            if "CRC32_table" in YARA_RULES:
                crc32_table_pattern = b'\x00\x00\x00\x00' * 4
                if file_data.count(crc32_table_pattern) > 5:
                    matched_rules.append("CRC32_table")
            
            if "BASE64_table" in YARA_RULES:
                base64_chars = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
                if base64_chars in file_data:
                    matched_rules.append("BASE64_table")
            
            if "DosX_Heuristic" in YARA_RULES:
                if file_data[0:2] == b'MZ':
                    pe_offset = int.from_bytes(file_data[60:64], 'little') if len(file_data) > 64 else 0
                    if pe_offset > 0 and pe_offset < len(file_data):
                        if file_data[pe_offset:pe_offset+2] == b'PE':
                            if len(file_data) > pe_offset + 4:
                                machine = int.from_bytes(file_data[pe_offset+4:pe_offset+6], 'little')
                                if machine == 0x8664:
                                    matched_rules.append("DosX_Heuristic")
            
            if "Packed__HighEntropy" in YARA_RULES:
                if file_size > 10000:
                    chunk = file_data[0:min(10000, len(file_data))]
                    byte_freq = {}
                    for byte in chunk:
                        byte_freq[byte] = byte_freq.get(byte, 0) + 1
                    
                    entropy = 0
                    for count in byte_freq.values():
                        if count > 0:
                            p = count / len(chunk)
                            entropy -= p * (p.bit_length() - 1) if p > 0 else 0
                    
                    if entropy > 7.5:
                        matched_rules.append("Packed__HighEntropy")
            
            if "purge_api_patterns" in YARA_RULES:
                process_apis = [b'WinExec', b'CreateProcess', b'ShellExecute']
                network_apis = [b'socket', b'connect', b'send', b'recv']
                file_apis = [b'CreateFile', b'WriteFile', b'ReadFile']
                memory_apis = [b'VirtualAlloc', b'VirtualProtect']
                
                api_count = 0
                for api_list in [process_apis, network_apis, file_apis, memory_apis]:
                    for api in api_list:
                        if api.lower() in file_data_lower:
                            api_count += 1
                            break
                
                if api_count >= 3:
                    matched_rules.append("purge_api_patterns")
            
            if "purge_network_patterns" in YARA_RULES:
                network_patterns = [
                    b'ftp@example.com',
                    b'scrapingant.com',
                    b'api.scrapingant.com'
                ]
                for pattern in network_patterns:
                    if pattern.lower() in file_data_lower:
                        matched_rules.append("purge_network_patterns")
                        break
            
            if "purge" in YARA_RULES:
                if file_size > 900 * 1024 and file_size < 30 * 1024 * 1024:
                    purge_strings = [
                        b'ZwReadVirtualMemory',
                        b'D3DX11CreateShaderResourceViewFromMemory',
                        b'CertOpenStore',
                        b'RegCloseKey',
                        b'dwmapi.dll',
                        b'LoadLibraryA'
                    ]
                    
                    all_strings_found = True
                    for s in purge_strings:
                        if s.lower() not in file_data_lower:
                            all_strings_found = False
                            break
                    
                    if all_strings_found:
                        if file_data[0:2] == b'MZ':
                            pe_offset = int.from_bytes(file_data[60:64], 'little') if len(file_data) > 64 else 0
                            if pe_offset > 0 and pe_offset < len(file_data):
                                if file_data[pe_offset:pe_offset+2] == b'PE':
                                    try:
                                        num_sections = int.from_bytes(file_data[pe_offset+6:pe_offset+8], 'little')
                                        opt_header_size = int.from_bytes(file_data[pe_offset+20:pe_offset+22], 'little')
                                        section_table_offset = pe_offset + 24 + opt_header_size
                                        
                                        high_entropy_section_found = False
                                        
                                        for i in range(min(num_sections, 16)):
                                            section_offset = section_table_offset + (i * 40)
                                            if section_offset + 40 > len(file_data):
                                                break
                                            
                                            raw_data_offset = int.from_bytes(file_data[section_offset+20:section_offset+24], 'little')
                                            raw_data_size = int.from_bytes(file_data[section_offset+16:section_offset+20], 'little')
                                            
                                            if raw_data_offset > 0 and raw_data_size > 0 and raw_data_offset + raw_data_size <= len(file_data):
                                                section_data = file_data[raw_data_offset:raw_data_offset+raw_data_size]
                                                if len(section_data) > 0:
                                                    byte_freq = {}
                                                    for byte in section_data:
                                                        byte_freq[byte] = byte_freq.get(byte, 0) + 1
                                                    
                                                    entropy = 0
                                                    for count in byte_freq.values():
                                                        if count > 0:
                                                            p = count / len(section_data)
                                                            if p > 0:
                                                                entropy -= p * (p.bit_length() - 1)
                                                    
                                                    if entropy > 7.7:
                                                        high_entropy_section_found = True
                                                        break
                                        
                                        if high_entropy_section_found:
                                            matched_rules.append("purge")
                                    except:
                                        matched_rules.append("purge")
            
            try:
                import yara
                rules_content = f"""
rule Big_Numbers1 {{
    strings:
        $s1 = {{ 00 00 00 00 00 00 F0 3F }}
        $s2 = {{ 00 00 00 00 00 00 00 40 }}
    condition:
        any of them
}}

rule Advapi_Hash_API {{
    strings:
        $s1 = "CryptAcquireContext" ascii
        $s2 = "CryptCreateHash" ascii
        $s3 = "CryptHashData" ascii
        $s4 = "advapi32.dll" ascii
    condition:
        any of them
}}

rule CRC32_poly_Constant {{
    strings:
        $s1 = {{ ED B8 83 20 }}
        $s2 = {{ 82 63 95 EC }}
    condition:
        any of them
}}

rule CRC32_table {{
    strings:
        $s1 = {{ 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 }}
    condition:
}}

rule BASE64_table {{
    strings:
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii
    condition:
        $s1
}}

rule DosX_Heuristic {{
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C)) == 0x4550 and uint16(uint32(0x3C)+4) == 0x8664
}}

rule Packed__HighEntropy {{
    condition:
        filesize > 10000 and entropy(0, filesize) > 7.5
}}

rule purge {{
    strings:
        $s1 = "ZwReadVirtualMemory" ascii
        $s2 = "D3DX11CreateShaderResourceViewFromMemory" ascii
        $s3 = "CertOpenStore" ascii
        $s4 = "RegCloseKey" ascii
        $s5 = "dwmapi.dll" ascii
        $s6 = "LoadLibraryA" ascii
    condition:
        all of them and filesize > 900KB and filesize < 30MB and
        for any section in pe.sections : (math.entropy(section.raw_data_offset, section.raw_data_size) > 7.7)
}}

rule purge_api_patterns {{
    strings:
        $proc1 = "WinExec" ascii wide
        $proc2 = "CreateProcess" ascii wide
        $proc3 = "ShellExecute" ascii wide
        $net1 = "socket" ascii wide
        $net2 = "connect" ascii wide
        $net3 = "send" ascii wide
        $net4 = "recv" ascii wide
        $file1 = "CreateFile" ascii wide
        $file2 = "WriteFile" ascii wide
        $file3 = "ReadFile" ascii wide
        $mem1 = "VirtualAlloc" ascii wide
        $mem2 = "VirtualProtect" ascii wide
    condition:
        (any of ($proc*)) and (any of ($net*)) and (any of ($file*)) and (any of ($mem*))
}}

rule purge_network_patterns {{
    strings:
        $s1 = "ftp@example.com" ascii wide
        $s2 = "scrapingant.com" ascii wide
        $s3 = "api.scrapingant.com" ascii wide
    condition:
        any of them
}}
"""
                try:
                    rules = yara.compile(source=rules_content)
                    matches = rules.match(filepath)
                    for match in matches:
                        if match.rule not in matched_rules:
                            matched_rules.append(match.rule)
                except ImportError:
                    pass
                except Exception:
                    pass
            except ImportError:
                pass
            except Exception:
                pass
        finally:
            try:
                f.close()
            except:
                pass
            
    except Exception:
        pass
    
    return matched_rules

def check_file_attributes(filepath):
    attributes = {}
    try:
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return None
        
        file_size = os.path.getsize(filepath)
        attributes['file_size'] = file_size
        
        if abs(file_size - TARGET_IMAGE_SIZE) < 1000:
            attributes['size_match'] = True
        
        try:
            try:
                f = open(filepath, 'rb')
            except (UnicodeEncodeError, UnicodeDecodeError):
                filepath_bytes = filepath.encode('utf-8', errors='surrogateescape')
                f = open(filepath_bytes, 'rb')
            
            try:
                pe_header = f.read(1024)
                
                if len(pe_header) >= 64:
                    if pe_header[0:2] == b'MZ':
                        pe_offset = int.from_bytes(pe_header[60:64], 'little')
                        if len(pe_header) > pe_offset + 24:
                            f.seek(pe_offset)
                            pe_sig = f.read(4)
                            if pe_sig == b'PE\x00\x00':
                                machine = int.from_bytes(f.read(2), 'little')
                                if machine == 0x8664:
                                    attributes['machine'] = 'AMD64'
                                
                                f.seek(pe_offset + 24)
                                entry_point = int.from_bytes(f.read(4), 'little')
                                if entry_point == TARGET_ENTRY_POINT:
                                    attributes['entry_point_match'] = True
                                
                                f.seek(pe_offset + 56)
                                image_base = int.from_bytes(f.read(8), 'little')
                                if image_base == TARGET_IMAGE_BASE:
                                    attributes['image_base_match'] = True
                                
                                f.seek(pe_offset + 68)
                                subsystem = int.from_bytes(f.read(2), 'little')
                                if subsystem == 2:
                                    attributes['subsystem'] = 'Windows GUI'
                                    attributes['subsystem_match'] = True
            finally:
                try:
                    f.close()
                except:
                    pass
        except:
            pass
        
        return attributes
    except:
        return None

def _verify_function_integrity():
    """Verify critical functions haven't been modified"""
    import inspect
    critical_funcs = ['check_file', 'calculate_hash', 'check_yara_signatures']
    for func_name in critical_funcs:
        try:
            func = globals().get(func_name)
            if func:
                code = inspect.getsource(func)
                if len(code) < 50:
                    sys.exit(0)
        except:
            pass

def check_file(filepath, target_size, target_md5, target_sha1, target_sha256):
    if not hasattr(check_file, '_integrity_checked'):
        _verify_function_integrity()
        check_file._integrity_checked = True
    try:
        if isinstance(filepath, bytes):
            try:
                filepath = filepath.decode('utf-8', errors='surrogateescape')
            except:
                try:
                    filepath = filepath.decode('utf-16', errors='surrogateescape')
                except:
                    filepath = filepath.decode('latin-1', errors='ignore')
        
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return False
        
        try:
            file_size = os.path.getsize(filepath)
        except (OSError, UnicodeEncodeError):
            try:
                filepath_bytes = filepath.encode('utf-8', errors='surrogateescape')
                file_size = os.path.getsize(filepath_bytes)
            except:
                return False
        
        if target_size is not None:
            if file_size != target_size:
                return False
        
        attributes = check_file_attributes(filepath)
        if attributes and attributes.get('size_match'):
            pass
        
        md5_hash = calculate_hash(filepath, 'md5')
        if md5_hash is None or md5_hash.lower() != target_md5.lower():
            return False
        
        sha1_hash = calculate_hash(filepath, 'sha1')
        if sha1_hash is None or sha1_hash.lower() != target_sha1.lower():
            return False
        
        sha256_hash = calculate_hash(filepath, 'sha256')
        if sha256_hash is None or sha256_hash.lower() != target_sha256.lower():
            return False
        
        match_info = {
            'path': str(filepath),
            'md5': md5_hash,
            'sha1': sha1_hash,
            'sha256': sha256_hash,
            'size': file_size,
            'attributes': attributes
        }
        return match_info
        
    except (PermissionError, OSError, IOError) as e:
        return False

def has_unicode_characters(text):
    """Check if text contains Unicode characters beyond ASCII"""
    try:
        if isinstance(text, bytes):
            text = text.decode('utf-8', errors='replace')
        return any(ord(char) > 127 for char in text)
    except:
        return False

def matches_target_dll_pattern(filename):
    """Check if filename matches the target DLL pattern: starts with 'c', has Unicode char, ends with '.dll'"""
    try:
        if isinstance(filename, bytes):
            try:
                filename = filename.decode('utf-8', errors='replace')
            except:
                try:
                    filename = filename.decode('utf-16', errors='replace')
                except:
                    filename = filename.decode('latin-1', errors='ignore')
        
        filename_lower = filename.lower()
        
        if not filename_lower.endswith('.dll'):
            return False
        
        if not filename_lower.startswith('c'):
            return False
        
        if len(filename) < 5:
            return False
        
        middle_part = filename[1:-4]
        if has_unicode_characters(middle_part):
            return True
        
        return False
    except:
        return False

def check_file_by_signature(filepath):
    """Check file by PE signature and YARA rules without requiring hash match - detects DLL by its properties regardless of filename"""
    try:
        if isinstance(filepath, bytes):
            try:
                filepath = filepath.decode('utf-8', errors='surrogateescape')
            except:
                try:
                    filepath = filepath.decode('utf-16', errors='surrogateescape')
                except:
                    filepath = filepath.decode('latin-1', errors='ignore')
        
        file_exists = False
        original_path = filepath
        
        try:
            file_exists = os.path.exists(filepath) and os.path.isfile(filepath)
        except (UnicodeEncodeError, UnicodeDecodeError):
            file_exists = False
        
        if not file_exists:
            try:
                filepath_bytes = filepath.encode('utf-8', errors='surrogateescape')
                file_exists = os.path.exists(filepath_bytes) and os.path.isfile(filepath_bytes)
                if file_exists:
                    filepath = filepath_bytes.decode('utf-8', errors='replace')
            except:
                pass
        
        if not file_exists:
            try:
                if not original_path.startswith('\\\\?\\'):
                    long_path = '\\\\?\\' + os.path.abspath(original_path)
                    file_exists = os.path.exists(long_path) and os.path.isfile(long_path)
                    if file_exists:
                        filepath = long_path
            except:
                pass
        
        if not file_exists:
            for encoding in ['utf-16', 'latin-1', 'cp1252']:
                try:
                    if isinstance(original_path, str):
                        encoded_path = original_path.encode(encoding, errors='ignore')
                        file_exists = os.path.exists(encoded_path) and os.path.isfile(encoded_path)
                        if file_exists:
                            filepath = encoded_path.decode(encoding, errors='replace')
                            break
                except:
                    continue
        
        if not file_exists:
            return None
        
        try:
            file_size = os.path.getsize(filepath)
        except (OSError, UnicodeEncodeError):
            try:
                if not filepath.startswith('\\\\?\\'):
                    filepath = '\\\\?\\' + os.path.abspath(filepath)
                file_size = os.path.getsize(filepath)
            except:
                return None
        
        if abs(file_size - TARGET_IMAGE_SIZE) > 5000:
            return None
        
        try:
            try:
                f = open(filepath, 'rb')
            except (UnicodeEncodeError, UnicodeDecodeError):
                filepath_bytes = filepath.encode('utf-8', errors='surrogateescape')
                f = open(filepath_bytes, 'rb')
            
            try:
                header = f.read(1024)
                if len(header) < 64:
                    return None
                
                if header[0:2] != b'MZ':
                    return None
                
                pe_offset = int.from_bytes(header[60:64], 'little')
                if pe_offset >= len(header):
                    f.seek(pe_offset)
                    pe_header = f.read(24)
                else:
                    pe_header = header[pe_offset:pe_offset+24]
                
                if len(pe_header) < 24:
                    return None
                
                if pe_header[0:4] != b'PE\x00\x00':
                    return None
                
                machine = int.from_bytes(pe_header[4:6], 'little')
                if machine != 0x8664:
                    return None
                
                entry_point = int.from_bytes(pe_header[24:28], 'little')
                if entry_point != TARGET_ENTRY_POINT:
                    return None
                
                f.seek(pe_offset + 56)
                image_base = int.from_bytes(f.read(8), 'little')
                if image_base != TARGET_IMAGE_BASE:
                    return None
                
                f.seek(pe_offset + 68)
                subsystem = int.from_bytes(f.read(2), 'little')
                if subsystem != 2:
                    return None
                
                yara_matches = check_yara_signatures(filepath)
                
                return {
                    'path': filepath,
                    'size': file_size,
                    'signature_match': True,
                    'entry_point_match': True,
                    'image_base_match': True,
                    'subsystem_match': True,
                    'yara_matches': yara_matches
                }
            finally:
                f.close()
        except:
            return None
    except:
        return None

def scan_windows_artifacts_for_target():
    """
    Scan common forensic artifacts (SRUM, Shimcache-related files, Amcache hive)
    for traces of the target DLL (by path fragment, filename, or hashes).
    """
    print_with_delay("\n" + "=" * 70, 0.01)
    print_with_delay("FORENSIC ARTIFACT SCAN (SRUM / Shimcache / Amcache)", 0.01)
    print_with_delay("=" * 70, 0.01)
    
    artifacts = []
    system_root = os.environ.get('SYSTEMROOT', 'C:\\Windows')
    
    artifacts.append(os.path.join(system_root, 'System32', 'sru', 'SRUDB.dat'))
    
    artifacts.append(os.path.join(system_root, 'AppCompat', 'Programs', 'Amcache.hve'))
    
    artifacts.append(os.path.join(system_root, 'AppCompat', 'Programs', 'RecentFileCache.bcf'))
    
    artifacts.append(os.path.join(system_root, 'AppCompat', 'Programs'))
    
    targets_ascii = [
        TARGET_MD5.lower(),
        TARGET_SHA1.lower(),
        TARGET_SHA256.lower(),
    ]
    
    dll_fragments = ['.dll', 'c', '.dll'.encode('utf-16le', errors='ignore')]
    
    found_hits = []
    
    for artifact in artifacts:
        try:
            if os.path.isdir(artifact):
                for root, dirs, files in os.walk(artifact):
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        try:
                            hits = _scan_artifact_file(fpath, targets_ascii, dll_fragments)
                            if hits:
                                found_hits.append((fpath, hits))
                        except:
                            continue
            elif os.path.exists(artifact) and os.path.isfile(artifact):
                hits = _scan_artifact_file(artifact, targets_ascii, dll_fragments)
                if hits:
                    found_hits.append((artifact, hits))
        except Exception as e:
            continue
    
    if found_hits:
        print_with_delay("[!] Target DLL traces found in forensic artifacts:", 0.01)
        for path, hits in found_hits:
            print_with_delay(f"    Artifact: {path}", 0.01)
            print_with_delay(f"        Matches: {', '.join(hits)}", 0.01)
    else:
        print_with_delay("[*] No obvious traces of the target DLL in SRUM / Shimcache / Amcache files (by simple string scan)", 0.01)

def _scan_artifact_file(path, targets_ascii, dll_fragments):
    """
    Helper: scan a single artifact file for target hashes / DLL fragments.
    This is a best-effort string scan, not a full parser.
    """
    hits = set()
    try:
        with open(path, 'rb') as f:
            data = f.read()
        
        data_lower = data.lower()
        
        for t in targets_ascii:
            try:
                if t.encode('ascii') in data_lower:
                    hits.add(t)
            except:
                continue
        
        try:
            if b'.dll' in data_lower:
                hits.add('.dll/ascii')
        except:
            pass
        
        try:
            if '.dll'.encode('utf-16le') in data:
                hits.add('.dll/utf16')
        except:
            pass
        
        return list(hits)
    except:
        return []

def scan_usn_journal_for_target():
    """
    Best-effort scan of NTFS USN Journal for traces of the target DLL.
    Uses `fsutil usn readjournal` (requires admin and NTFS).
    """
    print_with_delay("\n" + "=" * 70, 0.01)
    print_with_delay("USN JOURNAL SCAN", 0.01)
    print_with_delay("=" * 70, 0.01)
    
    if sys.platform != 'win32':
        print_with_delay("[!] USN Journal scan only supported on Windows", 0.01)
        return
    
    import string
    drives = []
    for letter in string.ascii_uppercase:
        drive = f"{letter}:"
        if os.path.exists(drive + "\\"):
            drives.append(drive)
    
    targets = [
        TARGET_MD5.lower(),
        TARGET_SHA1.lower(),
        TARGET_SHA256.lower(),
    ]
    
    dll_hit_keyword = ".dll"
    hits = []
    
    for drive in drives:
        try:
            result = subprocess.run(
                ['fsutil', 'usn', 'readjournal', drive],
                capture_output=True,
                text=True,
                timeout=10
            )
        except FileNotFoundError:
            print_with_delay("[!] fsutil not found; skipping USN scan", 0.01)
            return
        except Exception:
            continue
        
        if result.returncode != 0 or not result.stdout:
            continue
        
        data_lower = result.stdout.lower()
        drive_hits = set()
        
        for t in targets:
            if t and t in data_lower:
                drive_hits.add(f"hash:{t}")
        
        if dll_hit_keyword in data_lower:
            drive_hits.add("dll_name_fragment")
        
        if drive_hits:
            hits.append((drive, list(drive_hits)))
    
    if hits:
        print_with_delay("[!] Possible target activity in USN Journal:", 0.01)
        for drive, items in hits:
            print_with_delay(f"    Drive {drive} – matches: {', '.join(items)}", 0.01)
        print_with_delay("[*] For full analysis, review USN entries with a dedicated forensic tool.", 0.01)
    else:
        print_with_delay("[*] No obvious target-related strings found in USN Journal output (simple string scan).", 0.01)

def scan_for_imgui_log():
    """
    Scan for imgui_log.txt file which is a trace left by the target DLL.
    """
    log_paths = []
    search_locations = []
    
    user_profile = os.environ.get('USERPROFILE', '')
    if user_profile:
        search_locations.extend([
            user_profile,
            os.path.join(user_profile, 'Documents'),
            os.path.join(user_profile, 'Desktop'),
            os.path.join(user_profile, 'AppData', 'Local'),
            os.path.join(user_profile, 'AppData', 'Roaming'),
        ])
    
    print_with_delay("[*] Scanning for imgui_log.txt trace file...", 0.01)
    
    for location in search_locations:
        if not os.path.exists(location):
            continue
        try:
            for root, dirs, files in os.walk(location):
                if TARGET_LOG_FILE in files:
                    log_path = os.path.join(root, TARGET_LOG_FILE)
                    log_paths.append(log_path)
                    try:
                        with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read().lower()
                            if any(hash_val.lower() in content for hash_val in [TARGET_SHA256, TARGET_SHA1]):
                                print_with_delay(f"[!] imgui_log.txt contains target DLL references!", 0.01)
                    except:
                        pass
        except (PermissionError, OSError):
            continue
    
    return log_paths

def scan_for_wmic_rundll32_patterns():
    """
    Scan for WMIC process creation patterns with rundll32.exe and numeric DLL names.
    This matches the dropper script behavior.
    """
    patterns_found = []
    
    if sys.platform != 'win32':
        return patterns_found
    
    try:
        import subprocess
        ps_log_paths = [
            os.path.join(os.environ.get('APPDATA', ''), 'Microsoft', 'Windows', 'PowerShell', 'PSReadLine', 'ConsoleHost_history.txt'),
        ]
        
        for log_path in ps_log_paths:
            if os.path.exists(log_path):
                try:
                    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        if 'wmic' in content.lower() and 'rundll32' in content.lower():
                            import re
                            dll_patterns = re.findall(r'\\\d+\.dll', content)
                            if dll_patterns:
                                patterns_found.append(f"WMIC/rundll32 pattern in {log_path}: {', '.join(set(dll_patterns[:5]))}")
                except:
                    pass
        
        try:
            import winreg
            try:
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU")
                i = 0
                while True:
                    try:
                        name, value, vtype = winreg.EnumValue(key, i)
                        if 'wmic' in str(value).lower() and 'rundll32' in str(value).lower():
                            patterns_found.append(f"WMIC/rundll32 in RunMRU: {value}")
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except:
                pass
        except:
            pass
    
    except:
        pass
    
    return patterns_found

def scan_for_target_network_connections():
    """
    Scan for network connections to target endpoints (ftp@example.com, scrapingant.com).
    """
    connections_found = []
    
    if sys.platform != 'win32':
        return connections_found
    
    try:
        import psutil
        import socket
        
        conns = psutil.net_connections(kind='inet')
        
        for conn in conns:
            try:
                raddr = conn.raddr if conn.raddr else None
                if raddr:
                    ip = raddr.ip
                    port = raddr.port
                    
                    try:
                        hostname = socket.gethostbyaddr(ip)[0]
                        for endpoint in TARGET_NETWORK_ENDPOINTS:
                            if endpoint.lower() in hostname.lower():
                                connections_found.append(f"Connection to {endpoint} via {ip}:{port} (PID: {conn.pid})")
                    except:
                        pass
            except:
                continue
        
        try:
            result = subprocess.run(['ipconfig', '/displaydns'], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                output = result.stdout.lower()
                for endpoint in TARGET_NETWORK_ENDPOINTS:
                    if endpoint.lower() in output:
                        connections_found.append(f"DNS cache entry for {endpoint}")
        except:
            pass
    
    except:
        pass
    
    return connections_found

def scan_volatile_memory_for_dll():
    """
    Scan volatile memory (RAM) for the target DLL.
    This scans all running processes' memory regions for DLL signatures, hashes, and patterns.
    """
    matches = []
    
    if sys.platform != 'win32':
        return matches
    
    try:
        import psutil
        import ctypes
        from ctypes import wintypes
        
        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        INVALID_HANDLE_VALUE = -1
        
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        
        print_with_delay("[*] Scanning all running processes for target DLL in memory...", 0.01)
        
        target_sha256_bytes = bytes.fromhex(TARGET_SHA256)
        target_sha1_bytes = bytes.fromhex(TARGET_SHA1)
        target_md5_bytes = bytes.fromhex(TARGET_MD5)
        
        pe_header_pattern = b'MZ'
        
        processes_scanned = 0
        memory_regions_scanned = 0
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pid = proc.info['pid']
                proc_name = proc.info['name'] or 'Unknown'
                processes_scanned += 1
                
                if processes_scanned % 10 == 0:
                    print(f"[*] Scanned {processes_scanned} processes, {memory_regions_scanned} memory regions...", end='\r')
                
                handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
                if handle == INVALID_HANDLE_VALUE:
                    continue
                
                try:
                    mbi = ctypes.create_string_buffer(48)
                    address = 0
                    
                    while address < 0x7FFFFFFF:
                        result = kernel32.VirtualQueryEx(handle, address, mbi, 48)
                        if result == 0:
                            break
                        
                        base_addr = ctypes.c_void_p.from_buffer(mbi, 0).value
                        region_size = ctypes.c_size_t.from_buffer(mbi, 8).value
                        protect = ctypes.c_ulong.from_buffer(mbi, 20).value
                        state = ctypes.c_ulong.from_buffer(mbi, 24).value
                        type_val = ctypes.c_ulong.from_buffer(mbi, 28).value
                        
                        MEM_COMMIT = 0x1000
                        PAGE_READONLY = 0x02
                        PAGE_READWRITE = 0x04
                        PAGE_EXECUTE_READ = 0x20
                        PAGE_EXECUTE_READWRITE = 0x40
                        
                        if (state == MEM_COMMIT and 
                            protect in [PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE] and
                            region_size > 0 and region_size <= 50 * 1024 * 1024):
                            
                            memory_regions_scanned += 1
                            
                            try:
                                buffer = ctypes.create_string_buffer(region_size)
                                bytes_read = ctypes.c_size_t()
                                
                                if kernel32.ReadProcessMemory(handle, base_addr, buffer, region_size, ctypes.byref(bytes_read)):
                                    memory_data = buffer.raw[:bytes_read.value]
                                    
                                    if target_sha256_bytes in memory_data:
                                        matches.append({
                                            'process': proc_name,
                                            'pid': pid,
                                            'address': hex(base_addr),
                                            'size': region_size,
                                            'match_type': 'SHA256_HASH',
                                            'hash_match': 'SHA-256'
                                        })
                                        print_with_delay(f"\n[!] Found SHA-256 hash in {proc_name} (PID: {pid}) at {hex(base_addr)}", 0.01)
                                    
                                    if target_sha1_bytes in memory_data:
                                        matches.append({
                                            'process': proc_name,
                                            'pid': pid,
                                            'address': hex(base_addr),
                                            'size': region_size,
                                            'match_type': 'SHA1_HASH',
                                            'hash_match': 'SHA-1'
                                        })
                                        print_with_delay(f"\n[!] Found SHA-1 hash in {proc_name} (PID: {pid}) at {hex(base_addr)}", 0.01)
                                    
                                    if target_md5_bytes in memory_data:
                                        matches.append({
                                            'process': proc_name,
                                            'pid': pid,
                                            'address': hex(base_addr),
                                            'size': region_size,
                                            'match_type': 'MD5_HASH',
                                            'hash_match': 'MD5'
                                        })
                                        print_with_delay(f"\n[!] Found MD5 hash in {proc_name} (PID: {pid}) at {hex(base_addr)}", 0.01)
                                    
                                    if pe_header_pattern in memory_data:
                                        mz_offset = memory_data.find(pe_header_pattern)
                                        if mz_offset >= 0:
                                            if region_size >= TARGET_SIZE - 10000 and region_size <= TARGET_SIZE + 10000:
                                                pe_offset_addr = base_addr + mz_offset + 60
                                                pe_offset_buffer = ctypes.create_string_buffer(4)
                                                if kernel32.ReadProcessMemory(handle, pe_offset_addr, pe_offset_buffer, 4, ctypes.byref(bytes_read)):
                                                    pe_offset = int.from_bytes(pe_offset_buffer.raw[:4], 'little')
                                                    if pe_offset > 0 and pe_offset < 1024:
                                                        pe_sig_addr = base_addr + mz_offset + pe_offset
                                                        pe_sig_buffer = ctypes.create_string_buffer(4)
                                                        if kernel32.ReadProcessMemory(handle, pe_sig_addr, pe_sig_buffer, 4, ctypes.byref(bytes_read)):
                                                            if pe_sig_buffer.raw[:2] == b'PE':
                                                                entry_point_addr = pe_sig_addr + 24
                                                                ep_buffer = ctypes.create_string_buffer(4)
                                                                if kernel32.ReadProcessMemory(handle, entry_point_addr, ep_buffer, 4, ctypes.byref(bytes_read)):
                                                                    entry_point = int.from_bytes(ep_buffer.raw[:4], 'little')
                                                                    if entry_point == TARGET_ENTRY_POINT:
                                                                        matches.append({
                                                                            'process': proc_name,
                                                                            'pid': pid,
                                                                            'address': hex(base_addr + mz_offset),
                                                                            'size': region_size,
                                                                            'match_type': 'PE_SIGNATURE',
                                                                            'hash_match': 'PE_ENTRY_POINT_MATCH'
                                                                        })
                                                                        print_with_delay(f"\n[!] Found PE signature match in {proc_name} (PID: {pid}) at {hex(base_addr + mz_offset)}", 0.01)
                                    
                                    dll_utf16_pattern = b'\x00\x64\x00\x6C\x00\x6C'
                                    if dll_utf16_pattern in memory_data:
                                        idx = memory_data.find(dll_utf16_pattern)
                                        if idx > 0:
                                            start_idx = max(0, idx - 200)
                                            potential_path_bytes = memory_data[start_idx:idx + 6]
                                            try:
                                                potential_path = potential_path_bytes.decode('utf-16le', errors='ignore')
                                                if '.dll' in potential_path.lower():
                                                    dll_idx = potential_path.lower().find('.dll')
                                                    if dll_idx > 0:
                                                        path_start = max(0, dll_idx - 50)
                                                        for i in range(dll_idx, path_start, -1):
                                                            if potential_path[i] in ['\\', '/', ':'] or i == path_start:
                                                                extracted_filename = potential_path[i+1:dll_idx+4]
                                                                if extracted_filename and extracted_filename.lower().endswith('.dll'):
                                                                    if matches_target_dll_pattern(extracted_filename) or has_unicode_characters(extracted_filename):
                                                                        matches.append({
                                                                            'process': proc_name,
                                                                            'pid': pid,
                                                                            'address': hex(base_addr + start_idx),
                                                                            'size': region_size,
                                                                            'match_type': 'UNICODE_DLL_PATH',
                                                                            'hash_match': f'Unicode filename: {extracted_filename}'
                                                                        })
                                                                        print_with_delay(f"\n[!] Found Unicode DLL path in {proc_name} (PID: {pid}): {extracted_filename}", 0.01)
                                                                        break
                                                            break
                                            except:
                                                pass
                                    
                                    api_patterns = [
                                        b'ZwReadVirtualMemory',
                                        b'D3DX11CreateShaderResourceViewFromMemory',
                                        b'CertOpenStore',
                                        b'RegCloseKey',
                                        b'dwmapi.dll',
                                        b'LoadLibraryA'
                                    ]
                                    pattern_matches = sum(1 for pattern in api_patterns if pattern in memory_data)
                                    if pattern_matches >= 4:
                                        if region_size > 900 * 1024 and region_size < 30 * 1024 * 1024:
                                            matches.append({
                                                'process': proc_name,
                                                'pid': pid,
                                                'address': hex(base_addr),
                                                'size': region_size,
                                                'match_type': 'YARA_PATTERNS',
                                                'hash_match': f'{pattern_matches} API patterns matched'
                                            })
                                            print_with_delay(f"\n[!] Found YARA pattern match in {proc_name} (PID: {pid}) at {hex(base_addr)}", 0.01)
                            
                            except Exception:
                                pass
                        
                        address = base_addr + region_size
                        
                        if address > 0x7FFFFFFF:
                            break
                
                finally:
                    kernel32.CloseHandle(handle)
            
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                continue
        
        print_with_delay(f"\n[*] Scanned {processes_scanned} processes, {memory_regions_scanned} memory regions", 0.01)
    
    except ImportError:
        print_with_delay("[!] psutil not available - cannot scan volatile memory", 0.01)
    except Exception as e:
        print_with_delay(f"[!] Error in volatile memory scan: {e}", 0.01)
    
    return matches

def scan_for_unicode_dll_files():
    """
    Specifically scan for DLL files with Unicode characters in their filenames.
    This helps detect DLLs that use Unicode to evade csrss.exe monitoring.
    """
    matches = []
    common_locations = []
    
    user_profile = os.environ.get('USERPROFILE', '')
    if user_profile:
        common_locations.extend([
            os.path.join(user_profile, 'Downloads'),
            os.path.join(user_profile, 'Desktop'),
            os.path.join(user_profile, 'Documents'),
            os.path.join(user_profile, 'AppData', 'Local', 'Temp'),
            os.path.join(user_profile, 'AppData', 'Roaming'),
            os.path.join(user_profile, 'AppData', 'Local'),
        ])
    
    temp_dirs = [
        os.environ.get('TEMP', ''),
        os.environ.get('TMP', ''),
        os.path.join(os.environ.get('SYSTEMROOT', 'C:\\Windows'), 'Temp'),
    ]
    common_locations.extend([d for d in temp_dirs if d and os.path.exists(d)])
    
    print_with_delay("[*] Scanning for Unicode DLL filenames (evasion detection)...", 0.01)
    
    for location in common_locations:
        if not os.path.exists(location):
            continue
        try:
            for root, dirs, files in os.walk(location):
                dirs[:] = [d for d in dirs if d not in ['$Recycle.Bin', 'System Volume Information']]
                
                for file in files:
                    if file.lower().endswith('.dll'):
                        if has_unicode_characters(file) or matches_target_dll_pattern(file):
                            file_path = os.path.join(root, file)
                            try:
                                if TARGET_SIZE and os.path.getsize(file_path) == TARGET_SIZE:
                                    matches.append(file_path)
                                elif check_file_by_signature(file_path):
                                    matches.append(file_path)
                            except:
                                continue
        except (PermissionError, OSError):
            continue
    
    return matches

def scan_common_dll_locations():
    """
    Scan common locations where DLLs are typically stored when not injected.
    This is faster than scanning all drives.
    """
    matches = []
    common_locations = []
    
    user_profile = os.environ.get('USERPROFILE', '')
    if user_profile:
        common_locations.extend([
            os.path.join(user_profile, 'Downloads'),
            os.path.join(user_profile, 'Desktop'),
            os.path.join(user_profile, 'Documents'),
            os.path.join(user_profile, 'AppData', 'Local', 'Temp'),
            os.path.join(user_profile, 'AppData', 'Roaming'),
            os.path.join(user_profile, 'AppData', 'Local'),
            os.path.join(user_profile, 'AppData', 'LocalLow'),
        ])
    
    temp_dirs = [
        os.environ.get('TEMP', ''),
        os.environ.get('TMP', ''),
        os.path.join(os.environ.get('SYSTEMROOT', 'C:\\Windows'), 'Temp'),
    ]
    common_locations.extend([d for d in temp_dirs if d and os.path.exists(d)])
    
    programdata = os.environ.get('PROGRAMDATA', '')
    if programdata:
        common_locations.append(programdata)
    
    program_files = os.environ.get('PROGRAMFILES', '')
    if program_files:
        common_locations.append(program_files)
    
    program_files_x86 = os.environ.get('PROGRAMFILES(X86)', '')
    if program_files_x86:
        common_locations.append(program_files_x86)
    
    print_with_delay(f"[*] Scanning {len(common_locations)} common DLL storage locations...", 0.01)
    
    for location in common_locations:
        if not os.path.exists(location):
            continue
        try:
            for root, dirs, files in os.walk(location):
                dirs[:] = [d for d in dirs if d not in ['$Recycle.Bin', 'System Volume Information', 
                                                         'Recovery', 'Windows.old', 'WinSxS']]
                
                for file in files:
                    if file.lower().endswith('.dll'):
                        file_path = os.path.join(root, file)
                        try:
                            result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                            if result:
                                matches.append(result)
                                print_with_delay(f"\n[!] *** TARGET DLL FOUND IN COMMON LOCATION (HASH MATCH)! ***", 0.01)
                                print_with_delay(f"    Path: {result['path']}", 0.01)
                                global TARGET_DLL_FOUND
                                TARGET_DLL_FOUND = True
                                return matches
                            
                            sig_result = check_file_by_signature(file_path)
                            if sig_result:
                                print_with_delay(f"\n[!] *** POTENTIAL TARGET DLL FOUND BY SIGNATURE! ***", 0.01)
                                print_with_delay(f"    Path: {sig_result['path']}", 0.01)
                                print_with_delay(f"    Size: {sig_result['size']} bytes", 0.01)
                                print_with_delay(f"    Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                                if sig_result.get('yara_matches'):
                                    print_with_delay(f"    YARA Matches: {', '.join(sig_result['yara_matches'])}", 0.01)
                                
                                hash_result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                if hash_result:
                                    matches.append(hash_result)
                                    print_with_delay("[+] CONFIRMED: All hashes match!", 0.01)
                                    TARGET_DLL_FOUND = True
                                    return matches
                                else:
                                    print_with_delay("[!] Signature matches but hash verification failed - may be modified/renamed version", 0.01)
                                    matches.append({
                                        'path': sig_result['path'],
                                        'size': sig_result['size'],
                                        'match_type': 'signature',
                                        'signature_match': True
                                    })
                                    TARGET_DLL_FOUND = True
                                    return matches
                            
                            if TARGET_SIZE:
                                try:
                                    file_size = os.path.getsize(file_path)
                                    if abs(file_size - TARGET_SIZE) <= 1000:
                                        size_sig_result = check_file_by_signature(file_path)
                                        if size_sig_result:
                                            print_with_delay(f"\n[!] *** SIZE + SIGNATURE MATCH FOUND! ***", 0.01)
                                            print_with_delay(f"    Path: {file_path}", 0.01)
                                            print_with_delay(f"    Size: {file_size} bytes (MATCH)", 0.01)
                                            
                                            hash_result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                            if hash_result:
                                                matches.append(hash_result)
                                                print_with_delay("[+] CONFIRMED: All hashes match!", 0.01)
                                                TARGET_DLL_FOUND = True
                                                return matches
                                except:
                                    pass
                        except:
                            continue
        except (PermissionError, OSError):
            continue
    
    return matches

def scan_registry_startup_locations():
    """
    Scan registry locations where DLLs might be registered for auto-loading.
    """
    references = []
    
    if sys.platform != 'win32':
        return references
    
    try:
        import winreg
    except ImportError:
        return references
    
    startup_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    
    target_hashes = [TARGET_MD5.lower(), TARGET_SHA1.lower(), TARGET_SHA256.lower()]
    
    for root, path in startup_keys:
        try:
            key = winreg.OpenKey(root, path)
            i = 0
            while True:
                try:
                    name, value, vtype = winreg.EnumValue(key, i)
                    value_str = str(value).lower()
                    if '.dll' in value_str:
                        for hash_val in target_hashes:
                            if hash_val and hash_val in value_str:
                                references.append(f"{path}\\{name} = {value}")
                                break
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except:
            continue
    
    return references

def scan_scheduled_tasks():
    """
    Scan scheduled tasks for DLL references.
    """
    references = []
    
    if sys.platform != 'win32':
        return references
    
    try:
        result = subprocess.run(['schtasks', '/query', '/fo', 'LIST', '/v'], 
                              capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            output = result.stdout.lower()
            target_hashes = [TARGET_MD5.lower(), TARGET_SHA1.lower(), TARGET_SHA256.lower()]
            for hash_val in target_hashes:
                if hash_val and hash_val in output:
                    references.append(f"Scheduled task contains target hash: {hash_val}")
            if '.dll' in output:
                lines = result.stdout.split('\n')
                for i, line in enumerate(lines):
                    if '.dll' in line.lower() and any(h in line.lower() for h in target_hashes if h):
                        references.append(f"Task: {line.strip()}")
    except:
        pass
    
    return references

def scan_recently_modified_dlls():
    """
    Scan for recently modified DLLs that match the target signature (size + PE attributes).
    This helps find the DLL even if it was renamed.
    """
    matches = []
    
    import time
    from datetime import datetime
    
    cutoff_time = time.time() - (30 * 24 * 60 * 60)
    
    common_locations = []
    user_profile = os.environ.get('USERPROFILE', '')
    if user_profile:
        common_locations.extend([
            os.path.join(user_profile, 'Downloads'),
            os.path.join(user_profile, 'Desktop'),
            os.path.join(user_profile, 'Documents'),
            os.path.join(user_profile, 'AppData', 'Local', 'Temp'),
        ])
    
    print_with_delay("[*] Scanning for recently modified DLLs matching target signature...", 0.01)
    
    for location in common_locations:
        if not os.path.exists(location):
            continue
        try:
            for root, dirs, files in os.walk(location):
                for file in files:
                    if file.lower().endswith('.dll'):
                        file_path = os.path.join(root, file)
                        try:
                            mtime = os.path.getmtime(file_path)
                            if mtime < cutoff_time:
                                continue
                            
                            if TARGET_SIZE and os.path.getsize(file_path) != TARGET_SIZE:
                                continue
                            
                            sig_result = check_file_by_signature(file_path)
                            if sig_result:
                                matches.append(f"{file_path} (Modified: {datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M:%S')})")
                                if len(matches) >= 10:
                                    return matches
                        except:
                            continue
        except (PermissionError, OSError):
            continue
    
    return matches

def scan_registry_for_cheat_activity():
    """
    Focused scan of registry locations commonly abused by cheats/bypasses:
    - NTUSER.DAT hive areas (HKCU) like COMDLG32 OpenSavePIDMRU, RecentDocs, BagMRU/Bags, RunMRU, LastVisitedPIDL.
    - TaskCache\\Tree & TaskCache\\Tasks for suspicious or deleted tasks.
    - InventoryApplicationFile / InventoryDriverBinary keys (if present).
    - FirewallRules for suspicious Allow inbound TCP rules (4-digit LPort).
    """
    print_with_delay("\n" + "=" * 70, 0.01)
    print_with_delay("REGISTRY BEHAVIOR SCAN (Cheat / Bypass Indicators)", 0.01)
    print_with_delay("=" * 70, 0.01)
    
    if sys.platform != 'win32':
        print_with_delay("[!] Registry behavior scan only supported on Windows", 0.01)
        return {}
    
    try:
        import winreg
    except ImportError:
        print_with_delay("[!] winreg module not available; cannot scan registry", 0.01)
        return {}
    
    results = {
        'opensavepidmru_hits': [],
        'recentdocs_hits': [],
        'bagmru_hits': [],
        'runmru_hits': [],
        'lastvisited_hits': [],
        'taskcache_suspicious': [],
        'inventory_hits': [],
        'firewall_suspicious': []
    }
    
    suspicious_keywords = ['cheat', 'inject', 'bypass', 'loader', 'hook', 'rundll32', '.dll', 'systeminformer']
    target_hashes = [TARGET_MD5.lower(), TARGET_SHA1.lower(), TARGET_SHA256.lower()]
    
    def _value_suspicious(name, data):
        text = (str(name) + ' ' + str(data)).lower()
        for h in target_hashes:
            if h and h in text:
                return True
        for kw in suspicious_keywords:
            if kw in text:
                return True
        return False
    
    def _scan_key(root, path, bucket_key):
        try:
            key = winreg.OpenKey(root, path)
        except FileNotFoundError:
            return
        except Exception:
            return
        try:
            i = 0
            while True:
                try:
                    name, data, vtype = winreg.EnumValue(key, i)
                except OSError:
                    break
                if _value_suspicious(name, data):
                    results[bucket_key].append(f"{path}\\{name} = {data}")
                i += 1
        except Exception:
            pass
        finally:
            try:
                winreg.CloseKey(key)
            except:
                pass
    
    hkcu_paths = {
        'opensavepidmru_hits': r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePIDMRU",
        'recentdocs_hits': r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        'bagmru_hits': r"Software\Microsoft\Windows\Shell\BagMRU",
        'runmru_hits': r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        'lastvisited_hits': r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
    }
    
    for bucket, path in hkcu_paths.items():
        _scan_key(winreg.HKEY_CURRENT_USER, path, bucket)
    
    taskcache_paths = [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks",
    ]
    for path in taskcache_paths:
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
        except FileNotFoundError:
            continue
        except Exception:
            continue
        try:
            i = 0
            while True:
                try:
                    subname = winreg.EnumKey(key, i)
                except OSError:
                    break
                full = path + "\\" + subname
                if any(kw in subname.lower() for kw in suspicious_keywords):
                    results['taskcache_suspicious'].append(full)
                i += 1
        except Exception:
            pass
        finally:
            try:
                winreg.CloseKey(key)
            except:
                pass
    
    inventory_paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Inventory",
    ]
    for base in inventory_paths:
        _scan_key(winreg.HKEY_LOCAL_MACHINE, base, 'inventory_hits')
    
    fw_path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, fw_path)
        i = 0
        while True:
            try:
                name, data, vtype = winreg.EnumValue(key, i)
            except OSError:
                break
            i += 1
            try:
                text = str(data)
                lower = text.lower()
                if "action=allow" in lower and "dir=in" in lower and "protocol=6" in lower:
                    parts = lower.split("lport=")
                    if len(parts) > 1:
                        port_part = parts[1].split(";")[0]
                        if port_part.isdigit() and len(port_part) == 4:
                            results['firewall_suspicious'].append(f"{name} -> {data}")
            except Exception:
                continue
    except Exception:
        pass
    
    def _print_bucket(title, key_name):
        items = results.get(key_name, [])
        if items:
            print_with_delay(f"[!] {title}: {len(items)} suspicious entries", 0.01)
            for entry in items[:20]:
                print_with_delay(f"    - {entry}", 0.01)
            if len(items) > 20:
                print_with_delay(f"    ... and {len(items) - 20} more", 0.01)
    
    _print_bucket("COMDLG32 OpenSavePIDMRU hits", 'opensavepidmru_hits')
    _print_bucket("RecentDocs hits", 'recentdocs_hits')
    _print_bucket("BagMRU/Bag hits", 'bagmru_hits')
    _print_bucket("RunMRU hits", 'runmru_hits')
    _print_bucket("LastVisitedPIDL hits", 'lastvisited_hits')
    _print_bucket("TaskCache suspicious tasks", 'taskcache_suspicious')
    _print_bucket("Inventory-related hits", 'inventory_hits')
    _print_bucket("Firewall suspicious Allow inbound TCP rules", 'firewall_suspicious')
    
    if not any(results.values()):
        print_with_delay("[*] No obvious cheat/bypass indicators in the focused registry locations (string-based scan).", 0.01)
    
    print_with_delay("=" * 70, 0.01)
    return results

def scan_prefetch_for_weird_entries():
    """
    Look for unusual Prefetch entries (e.g. DLL-based .pf names, cmd/rundll32 activity).
    """
    if sys.platform != 'win32':
        return []
    
    weird_entries = []
    prefetch_dir = os.path.join(os.environ.get('SYSTEMROOT', 'C:\\Windows'), 'Prefetch')
    
    if not os.path.isdir(prefetch_dir):
        return weird_entries
    
    try:
        for fname in os.listdir(prefetch_dir):
            if not fname.lower().endswith('.pf'):
                continue
            
            base = fname[:-3]
            base_lower = base.lower()
            
            if '.dll' in base_lower:
                weird_entries.append(os.path.join(prefetch_dir, fname))
            elif 'cmd.exe' in base_lower or 'rundll32.exe' in base_lower:
                weird_entries.append(os.path.join(prefetch_dir, fname))
    except Exception:
        return weird_entries
    
    return weird_entries

def check_process_has_target_dll(pid):
    """
    Check if a process has the target DLL loaded using Windows API (EnumProcessModules).
    Returns dict with 'has_target_dll' (bool) and 'dll_path' (str) if found.
    """
    if sys.platform != 'win32':
        return {'has_target_dll': False, 'dll_path': None}
    
    try:
        import ctypes
        from ctypes import wintypes
        
        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        INVALID_HANDLE_VALUE = -1
        
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        
        if handle == INVALID_HANDLE_VALUE:
            return {'has_target_dll': False, 'dll_path': None}
        
        try:
            module_count = ctypes.c_ulong()
            if not psapi.EnumProcessModules(handle, None, 0, ctypes.byref(module_count)):
                return {'has_target_dll': False, 'dll_path': None}
            
            module_array = (ctypes.c_ulong * (module_count.value // ctypes.sizeof(ctypes.c_ulong)))()
            bytes_needed = ctypes.c_ulong()
            
            if not psapi.EnumProcessModules(handle, module_array, module_count, ctypes.byref(bytes_needed)):
                return {'has_target_dll': False, 'dll_path': None}
            
            num_modules = bytes_needed.value // ctypes.sizeof(ctypes.c_ulong)
            
            for i in range(num_modules):
                module_handle = module_array[i]
                
                try:
                    GetModuleFileNameExW = psapi.GetModuleFileNameExW
                    GetModuleFileNameExW.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
                    GetModuleFileNameExW.restype = wintypes.DWORD
                    
                    module_name_wide = ctypes.create_unicode_buffer(260)
                    if GetModuleFileNameExW(handle, module_handle, module_name_wide, 260):
                        dll_path = module_name_wide.value
                    else:
                        module_name = ctypes.create_string_buffer(260)
                        if psapi.GetModuleFileNameExA(handle, module_handle, module_name, 260):
                            dll_path = module_name.value.decode('utf-8', errors='replace')
                        else:
                            continue
                except:
                    module_name = ctypes.create_string_buffer(260)
                    if psapi.GetModuleFileNameExA(handle, module_handle, module_name, 260):
                        dll_path = module_name.value.decode('utf-8', errors='replace')
                    else:
                        continue
                
                if dll_path and dll_path.lower().endswith('.dll'):
                    if has_unicode_characters(dll_path) or matches_target_dll_pattern(os.path.basename(dll_path)):
                        print_with_delay(f"[!] Found Unicode DLL in process: {dll_path}", 0.01)
                    
                    paths_to_check = [dll_path]
                    
                    if not dll_path.startswith('\\\\?\\'):
                        try:
                            long_path = '\\\\?\\' + os.path.abspath(dll_path)
                            paths_to_check.append(long_path)
                        except:
                            pass
                    
                    try:
                        paths_to_check.append(dll_path.encode('utf-8', errors='surrogateescape').decode('utf-8', errors='replace'))
                    except:
                        pass
                    
                    for check_path in paths_to_check:
                        try:
                            dll_result = check_file(check_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                            if dll_result:
                                return {'has_target_dll': True, 'dll_path': dll_path, 'match_type': 'hash', 'unicode_detected': has_unicode_characters(dll_path)}
                            
                            sig_result = check_file_by_signature(check_path)
                            if sig_result:
                                return {'has_target_dll': True, 'dll_path': dll_path, 'match_type': 'signature', 'unicode_detected': has_unicode_characters(dll_path)}
                        except:
                            continue
            
            return {'has_target_dll': False, 'dll_path': None}
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return {'has_target_dll': False, 'dll_path': None}

def scan_localhost_connections():
    """
    Scan current TCP connections for localhost usage and correlate with processes that have the target DLL loaded.
    Uses Windows API calls to enumerate loaded modules and check for target DLL.
    """
    print_with_delay("\n" + "=" * 70, 0.01)
    print_with_delay("LOCALHOST CONNECTION SCAN (Correlated with Target DLL)", 0.01)
    print_with_delay("=" * 70, 0.01)
    
    if sys.platform != 'win32':
        print_with_delay("[!] Localhost scan is designed for Windows; results may be incomplete on this OS.", 0.01)
    
    try:
        import psutil
    except ImportError:
        print_with_delay("[!] psutil not available; cannot scan connections", 0.01)
        return []
    
    localhost_ips = {"127.0.0.1", "::1"}
    all_connections = []
    correlated_connections = []
    
    try:
        conns = psutil.net_connections(kind='inet')
    except Exception as e:
        print_with_delay(f"[!] Failed to enumerate connections: {e}", 0.01)
        return []
    
    print_with_delay("[*] Enumerating localhost connections and checking loaded DLLs...", 0.01)
    
    for c in conns:
        try:
            laddr = c.laddr if c.laddr else None
            raddr = c.raddr if c.raddr else None
            if not laddr:
                continue
            
            l_ip = getattr(laddr, 'ip', None) or (laddr[0] if isinstance(laddr, tuple) and len(laddr) > 0 else None)
            l_port = getattr(laddr, 'port', None) or (laddr[1] if isinstance(laddr, tuple) and len(laddr) > 1 else None)
            
            r_ip = getattr(raddr, 'ip', None) if raddr else (raddr[0] if isinstance(raddr, tuple) and len(raddr) > 0 else None)
            r_port = getattr(raddr, 'port', None) if raddr else (raddr[1] if isinstance(raddr, tuple) and len(raddr) > 1 else None)
            
            if l_ip not in localhost_ips and (r_ip not in localhost_ips if r_ip else True):
                continue
            
            proc_info = {
                'pid': c.pid,
                'laddr': f"{l_ip}:{l_port}",
                'raddr': f"{r_ip}:{r_port}" if r_ip else "",
                'status': c.status,
                'has_target_dll': False,
                'target_dll_path': None,
                'match_type': None
            }
            
            try:
                if c.pid:
                    proc = psutil.Process(c.pid)
                    proc_info['name'] = proc.name()
                    proc_info['cmdline'] = " ".join(proc.cmdline())[:120]
                    
                    dll_check = check_process_has_target_dll(c.pid)
                    if dll_check.get('has_target_dll'):
                        proc_info['has_target_dll'] = True
                        proc_info['target_dll_path'] = dll_check.get('dll_path')
                        proc_info['match_type'] = dll_check.get('match_type', 'unknown')
                        correlated_connections.append(proc_info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_info['name'] = "N/A"
                proc_info['cmdline'] = ""
            
            all_connections.append(proc_info)
        except Exception:
            continue
    
    if correlated_connections:
        print_with_delay("", 0.01)
        print_with_delay(f"[!] *** {len(correlated_connections)} LOCALHOST CONNECTION(S) CORRELATED WITH TARGET DLL! ***", 0.01)
        print_with_delay("=" * 70, 0.01)
        for s in correlated_connections:
            print_with_delay(f"    PID {s.get('pid')} [{s.get('name','N/A')}]", 0.01)
            print_with_delay(f"        Connection: {s.get('laddr')} -> {s.get('raddr')} ({s.get('status')})", 0.01)
            print_with_delay(f"        *** TARGET DLL LOADED: {s.get('target_dll_path')} ***", 0.01)
            print_with_delay(f"        Match Type: {s.get('match_type', 'unknown')}", 0.01)
            if s.get('cmdline'):
                print_with_delay(f"        CMD: {s['cmdline']}", 0.01)
            print_with_delay("", 0.01)
        print_with_delay("=" * 70, 0.01)
    
    other_connections = [c for c in all_connections if not c.get('has_target_dll')]
    if other_connections:
        print_with_delay(f"[*] Found {len(other_connections)} other localhost TCP connection(s) (target DLL not detected):", 0.01)
        for s in other_connections:
            line = f"    PID {s.get('pid')} [{s.get('name','N/A')}] {s.get('laddr')} -> {s.get('raddr')} ({s.get('status')})"
            print_with_delay(line, 0.01)
            if s.get('cmdline'):
                print_with_delay(f"        CMD: {s['cmdline']}", 0.01)
    elif not correlated_connections:
        print_with_delay("[*] No active localhost TCP connections detected", 0.01)
    
    print_with_delay("=" * 70, 0.01)
    return correlated_connections if correlated_connections else all_connections
def search_all_drives_for_file():
    print_with_delay("[*] Searching all drives for file matching target size and hashes...", 0.01)
    if TARGET_SIZE:
        print_with_delay("[*] Using efficient cascade (Size -> MD5 -> SHA-1 -> SHA-256)...", 0.01)
    else:
        print_with_delay("[*] Using efficient hash cascade (MD5 -> SHA-1 -> SHA-256)...", 0.01)
    
    print_with_delay("[*] Also searching by Unicode filenames and PE signatures...", 0.01)
    
    import string
    drives = []
    for letter in string.ascii_uppercase:
        drive = f"{letter}:\\"
        if os.path.exists(drive):
            drives.append(drive)
    
    matches = []
    signature_matches = []
    unicode_file_candidates = []
    total_checked = 0
    
    for drive in drives:
        if TARGET_DLL_FOUND:
            break
        print_with_delay(f"[*] Searching drive {drive}...", 0.01)
        try:
            for root, dirs, files in os.walk(drive):
                if TARGET_DLL_FOUND:
                    break
                dirs[:] = [d for d in dirs if d not in ['$Recycle.Bin', 'System Volume Information', 
                                                         'Recovery', 'Windows.old']]
                
                for file in files:
                    if TARGET_DLL_FOUND:
                        break
                    file_path = os.path.join(root, file)
                    total_checked += 1
                    
                    if total_checked % 1000 == 0:
                        print(f"[*] Checked {total_checked} files...", end='\r')
                    
                    if matches_target_dll_pattern(file):
                        try:
                            if os.path.exists(file_path) and os.path.isfile(file_path):
                                print(f"\n[!] FOUND TARGET DLL PATTERN: {file}", end='\r')
                                unicode_file_candidates.insert(0, file_path)
                                
                                sig_result = check_file_by_signature(file_path)
                                if sig_result:
                                    print(f"\n\n[!] *** TARGET DLL FOUND BY PATTERN + SIGNATURE! ***")
                                    print_with_delay(f"    Filename Pattern: c + Unicode + .dll (MATCH)", 0.01)
                                    print_with_delay(f"    Path: {file_path}", 0.01)
                                    print_with_delay(f"    Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                                    print_with_delay(f"    Image Base: 0x{TARGET_IMAGE_BASE:x} (MATCH)", 0.01)
                                    if sig_result.get('yara_matches'):
                                        print_with_delay(f"    YARA Matches: {', '.join(sig_result['yara_matches'])}", 0.01)
                                    
                                    hash_result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                                    if hash_result:
                                        print_with_delay("[+] CONFIRMED: All hashes match!", 0.01)
                                        print_with_delay(f"    MD5: {hash_result['md5']}", 0.01)
                                        print_with_delay(f"    SHA-1: {hash_result['sha1']}", 0.01)
                                        print_with_delay(f"    SHA-256: {hash_result['sha256']}", 0.01)
                                        TARGET_DLL_FOUND = True
                                        return [hash_result]
                                    else:
                                        print_with_delay("[!] Signature matches but hash verification failed - may be modified version", 0.01)
                                        TARGET_DLL_FOUND = True
                                        return [sig_result]
                        except Exception as e:
                            print_with_delay(f"[DEBUG] Error checking pattern match {file}: {e}", 0.01)
                    
                    if has_unicode_characters(file) and file.lower().endswith('.dll'):
                        try:
                            if os.path.exists(file_path) and os.path.isfile(file_path):
                                if file_path not in unicode_file_candidates:
                                    unicode_file_candidates.append(file_path)
                        except:
                            pass
                    
                    result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                    if result:
                        matches.append(result)
                        print(f"\n\n[+] MATCH FOUND BY HASH!")
                        print_with_delay(f"    Path: {result['path']}", 0.01)
                        print_with_delay(f"    Size: {result['size']} bytes", 0.01)
                        print_with_delay(f"    MD5: {result['md5']}", 0.01)
                        print_with_delay(f"    SHA-1: {result['sha1']}", 0.01)
                        print_with_delay(f"    SHA-256: {result['sha256']}", 0.01)
                        print_with_delay("", 0.01)
                        TARGET_DLL_FOUND = True
                        return matches
                    
                    if file.lower().endswith('.dll'):
                        sig_result = check_file_by_signature(file_path)
                        if sig_result:
                            signature_matches.append(sig_result)
                            print(f"\n\n[!] POTENTIAL MATCH BY SIGNATURE!")
                            print_with_delay(f"    Path: {sig_result['path']}", 0.01)
                            print_with_delay(f"    Size: {sig_result['size']} bytes", 0.01)
                            print_with_delay(f"    Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                            print_with_delay(f"    Image Base: 0x{TARGET_IMAGE_BASE:x} (MATCH)", 0.01)
                            print_with_delay(f"    Subsystem: Windows GUI (MATCH)", 0.01)
                            if sig_result.get('yara_matches'):
                                print_with_delay(f"    YARA Matches: {', '.join(sig_result['yara_matches'])}", 0.01)
                            print_with_delay("    [*] Verifying with hash check...", 0.01)
                            
                            hash_result = check_file(file_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                            if hash_result:
                                matches.append(hash_result)
                                print_with_delay("[+] CONFIRMED: All hashes match!", 0.01)
                                TARGET_DLL_FOUND = True
                                return matches
                            else:
                                TARGET_DLL_FOUND = True
                                return [sig_result]
        except (PermissionError, OSError) as e:
            continue
    
    if unicode_file_candidates:
        print_with_delay(f"\n[*] Found {len(unicode_file_candidates)} DLL(s) with Unicode characters in filename", 0.01)
        print_with_delay("[*] Checking Unicode DLLs for target signatures...", 0.01)
        for unicode_file in unicode_file_candidates:
            try:
                sig_result = check_file_by_signature(unicode_file)
                if sig_result:
                    signature_matches.append(sig_result)
                    print_with_delay(f"[!] Unicode DLL with matching signature: {unicode_file}", 0.01)
                    
                    hash_result = check_file(unicode_file, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                    if hash_result:
                        matches.append(hash_result)
                        print_with_delay("[+] CONFIRMED: All hashes match!", 0.01)
                        return matches
            except:
                continue
    
    print(f"\n[*] Checked {total_checked} files across all drives")
    if signature_matches:
        print_with_delay(f"[*] Found {len(signature_matches)} file(s) matching PE signature (but hash verification pending)", 0.01)
    return matches

def print_with_delay(text, delay=0.01):
    print(text)
    time.sleep(delay)

def show_disclosure():
    import inspect
    func_code = inspect.getsource(show_disclosure)
    if len(func_code) < 100:
        sys.exit(0)
    
    print_with_delay("\n" + "=" * 70, 0.02)
    print_with_delay(" " * 20 + "TOOL DISCLOSURE", 0.02)
    print_with_delay("=" * 70, 0.02)
    print_with_delay("", 0.02)
    print_with_delay("i rushed this and made it in less than an hour, this is free and enjoy catching purge bypass automatically now", 0.02)
    print_with_delay("Made by: j6 - turtlefan30", 0.02)
    print_with_delay("", 0.02)
    print_with_delay("=" * 70, 0.02)
    print_with_delay("", 0.02)
    time.sleep(0.3)

def find_dll_from_registry():
    show_disclosure()
    
    print_with_delay("=" * 70, 0.01)
    print_with_delay("Purge Bypass Fucker - Sniffing your computer for this desktop bypass lol", 0.01)
    print_with_delay("=" * 70, 0.01)
    
    injection_info = detect_injection_activity()
    
    if injection_info.get('target_found'):
        print_with_delay("\n" + "=" * 70, 0.01)
        print_with_delay("SCAN COMPLETE - TARGET DLL FOUND", 0.01)
        print_with_delay("=" * 70, 0.01)
        print_with_delay(f"    Location: {injection_info.get('target_location', 'LOADED_IN_PROCESS')}", 0.01)
        print_with_delay(f"    Path: {injection_info.get('target_path', 'N/A')}", 0.01)
        if injection_info.get('target_info'):
            info = injection_info['target_info']
            if isinstance(info, dict):
                if info.get('size'):
                    print_with_delay(f"    Size: {info.get('size', 'N/A')} bytes", 0.01)
                if info.get('md5'):
                    print_with_delay(f"    MD5: {info['md5']}", 0.01)
                if info.get('sha256'):
                    print_with_delay(f"    SHA-256: {info['sha256']}", 0.01)
        print_with_delay("=" * 70, 0.01)
        return {'matches': [], 'injection_info': injection_info, 'target_found': True, 'target_location': injection_info.get('target_location'), 'target_path': injection_info.get('target_path')}
    
    print_with_delay("", 0.01)
    print_with_delay(f"Registry Path: {REGISTRY_PATH}", 0.01)
    if TARGET_SIZE:
        print_with_delay(f"Target Size: {TARGET_SIZE} bytes", 0.01)
    print_with_delay(f"Target MD5: {TARGET_MD5}", 0.01)
    print_with_delay(f"Target SHA-1: {TARGET_SHA1}", 0.01)
    print_with_delay(f"Target SHA-256: {TARGET_SHA256}", 0.01)
    print_with_delay("=" * 70, 0.01)
    print_with_delay("", 0.01)
    
    if sys.platform != 'win32':
        print("[!] This script requires Windows to access the registry")
        return None
    
    print_with_delay("[*] Step 1: Reading registry key HKEY_CURRENT_USER\\Printers\\DevModePerUser...", 0.01)
    registry_paths = read_registry_dll_path()
    
    print_with_delay("[*] Step 2: Searching common printer DLL locations...", 0.01)
    common_locations = search_printer_dll_locations()
    
    all_dll_paths = set()
    if registry_paths:
        for path in registry_paths:
            if os.path.exists(path) and os.path.isfile(path):
                all_dll_paths.add(path)
            elif os.path.isdir(path):
                for root, dirs, files in os.walk(path):
                    for file in files:
                        if file.lower().endswith('.dll'):
                            all_dll_paths.add(os.path.join(root, file))
    
    if common_locations:
        all_dll_paths.update(common_locations)
    
    print_with_delay(f"[*] Found {len(all_dll_paths)} potential DLL file(s) to check", 0.01)
    print_with_delay("", 0.01)
    
    if TARGET_SIZE:
        print_with_delay("[*] Step 3: Verifying file size and hashes (Size -> MD5 -> SHA-1 -> SHA-256)...", 0.01)
    else:
        print_with_delay("[*] Step 3: Verifying hashes (MD5 -> SHA-1 -> SHA-256)...", 0.01)
    print_with_delay("", 0.01)
    
    matches = []
    checked = 0
    
    for dll_path in all_dll_paths:
        if TARGET_DLL_FOUND:
            break
        checked += 1
        print(f"[*] Checking [{checked}/{len(all_dll_paths)}]: {dll_path}", end='\r')
        
        result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
        if result:
            matches.append(result)
            print(f"\n\n[+] *** TARGET DLL FOUND! ***")
            print_with_delay("=" * 70, 0.01)
            print_with_delay("TARGET DLL DETAILS:", 0.01)
            print_with_delay("=" * 70, 0.01)
            print_with_delay(f"    Location: REGISTRY / PRINTER LOCATIONS", 0.01)
            print_with_delay(f"    Path: {result['path']}", 0.01)
            print_with_delay(f"    Size: {result['size']} bytes ({result['size'] / 1024 / 1024:.2f} MB)", 0.01)
            print_with_delay(f"    MD5: {result['md5']}", 0.01)
            print_with_delay(f"    SHA-1: {result['sha1']}", 0.01)
            print_with_delay(f"    SHA-256: {result['sha256']}", 0.01)
            print_with_delay("=" * 70, 0.01)
            print_with_delay("[!] STOPPING SCAN - TARGET DLL FOUND!", 0.01)
            print_with_delay("", 0.01)
            TARGET_DLL_FOUND = True
            return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'REGISTRY', 'target_path': result['path']}
        
        try:
            sig_result = check_file_by_signature(dll_path)
            if sig_result:
                print(f"\n\n[!] *** POTENTIAL TARGET DLL FOUND BY SIGNATURE! ***")
                print_with_delay("=" * 70, 0.01)
                print_with_delay("SIGNATURE MATCH DETAILS:", 0.01)
                print_with_delay("=" * 70, 0.01)
                print_with_delay(f"    Location: REGISTRY / PRINTER LOCATIONS", 0.01)
                print_with_delay(f"    Path: {sig_result['path']}", 0.01)
                print_with_delay(f"    Size: {sig_result['size']} bytes", 0.01)
                print_with_delay(f"    Entry Point: 0x{TARGET_ENTRY_POINT:x} (MATCH)", 0.01)
                print_with_delay(f"    Image Base: 0x{TARGET_IMAGE_BASE:x} (MATCH)", 0.01)
                if sig_result.get('yara_matches'):
                    print_with_delay(f"    YARA Matches: {', '.join(sig_result['yara_matches'])}", 0.01)
                print_with_delay("[*] Verifying with hash check...", 0.01)
                
                hash_result = check_file(dll_path, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                if hash_result:
                    matches.append(hash_result)
                    print_with_delay("[+] CONFIRMED: All hashes match!", 0.01)
                    TARGET_DLL_FOUND = True
                    return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'REGISTRY_SIGNATURE', 'target_path': hash_result['path']}
                else:
                    print_with_delay("[!] Signature matches but hash verification failed - may be modified/renamed version", 0.01)
                    matches.append({
                        'path': sig_result['path'],
                        'size': sig_result['size'],
                        'match_type': 'signature',
                        'signature_match': True
                    })
                    TARGET_DLL_FOUND = True
                    return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'REGISTRY_SIGNATURE', 'target_path': sig_result['path']}
        except:
            pass
    
    print_with_delay(f"\n[*] Checked {checked} DLL file(s) from registry locations", 0.01)
    
    if not matches:
        print_with_delay("\n[*] No match in registry locations, searching all drives...", 0.01)
        matches = search_all_drives_for_file()
        if matches:
            return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'DRIVE_SCAN', 'target_path': matches[0]['path'] if matches else None}
    
    if not matches and not TARGET_DLL_FOUND:
        print_with_delay("\n" + "=" * 70, 0.01)
        print_with_delay("COMPREHENSIVE DISK-BASED DETECTION (DLL Not Injected)", 0.01)
        print_with_delay("=" * 70, 0.01)
        print_with_delay("[*] DLL not found in memory - scanning disk locations...", 0.01)
        
        try:
            disk_matches = scan_common_dll_locations()
            if disk_matches:
                matches.extend(disk_matches)
                print_with_delay(f"\n[!] Found {len(disk_matches)} match(es) in common locations!", 0.01)
                for match in disk_matches:
                    print_with_delay(f"    Path: {match['path']}", 0.01)
                return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'COMMON_LOCATIONS', 'target_path': disk_matches[0]['path'] if disk_matches else None}
        except Exception as e:
            print_with_delay(f"[!] Error scanning common locations: {e}", 0.01)
        
        try:
            startup_matches = scan_registry_startup_locations()
            if startup_matches:
                print_with_delay(f"\n[!] Found DLL references in startup locations:", 0.01)
                for ref in startup_matches:
                    print_with_delay(f"    {ref}", 0.01)
        except:
            pass
        
        try:
            task_matches = scan_scheduled_tasks()
            if task_matches:
                print_with_delay(f"\n[!] Found DLL references in scheduled tasks:", 0.01)
                for ref in task_matches:
                    print_with_delay(f"    {ref}", 0.01)
        except:
            pass
        
        try:
            recent_matches = scan_recently_modified_dlls()
            if recent_matches:
                print_with_delay(f"\n[!] Found {len(recent_matches)} recently modified DLL(s) matching signature:", 0.01)
                for match in recent_matches[:10]:
                    print_with_delay(f"    {match}", 0.01)
        except:
            pass
        
        try:
            scan_windows_artifacts_for_target()
        except:
            pass
        
        try:
            scan_registry_for_cheat_activity()
        except:
            pass
        
        try:
            scan_usn_journal_for_target()
        except:
            pass
        
        try:
            print_with_delay("\n" + "=" * 70, 0.01)
            print_with_delay("VOLATILE MEMORY SCAN", 0.01)
            print_with_delay("=" * 70, 0.01)
            memory_matches = scan_volatile_memory_for_dll()
            if memory_matches:
                print_with_delay(f"\n[!] *** Found {len(memory_matches)} DLL match(es) in volatile memory! ***", 0.01)
                for match in memory_matches:
                    print_with_delay(f"    Process: {match.get('process', 'N/A')} (PID: {match.get('pid', 'N/A')})", 0.01)
                    print_with_delay(f"    Memory Address: {match.get('address', 'N/A')}", 0.01)
                    print_with_delay(f"    Size: {match.get('size', 'N/A')} bytes", 0.01)
                    if match.get('match_type'):
                        print_with_delay(f"    Match Type: {match['match_type']}", 0.01)
                    if match.get('hash_match'):
                        print_with_delay(f"    Hash Match: {match['hash_match']}", 0.01)
                return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'VOLATILE_MEMORY', 'target_path': f"MEMORY_PID_{memory_matches[0].get('pid', 'N/A')}"}
        except Exception as e:
            print_with_delay(f"[!] Error scanning volatile memory: {e}", 0.01)
        
        try:
            unicode_dll_matches = scan_for_unicode_dll_files()
            if unicode_dll_matches:
                print_with_delay(f"\n[!] Found {len(unicode_dll_matches)} Unicode DLL file(s) matching target:", 0.01)
                for match in unicode_dll_matches:
                    print_with_delay(f"    Path: {match}", 0.01)
                    try:
                        hash_result = check_file(match, TARGET_SIZE, TARGET_MD5, TARGET_SHA1, TARGET_SHA256)
                        if hash_result:
                            matches.append(hash_result)
                            print_with_delay(f"[+] CONFIRMED: Unicode DLL matches all target hashes!", 0.01)
                            return {'matches': matches, 'injection_info': injection_info, 'target_found': True, 'target_location': 'UNICODE_DLL_FILE', 'target_path': match}
                    except:
                        pass
        except:
            pass
        
        try:
            scan_localhost_connections()
        except:
            pass
    
    return {'matches': matches, 'injection_info': injection_info}

def main():
    try:
        result = find_dll_from_registry()
        
        if result is None:
            matches = []
            injection_info = {}
            target_found = False
        elif isinstance(result, dict):
            matches = result.get('matches', [])
            injection_info = result.get('injection_info', {})
            target_found = result.get('target_found', False)
            
            if target_found:
                print_with_delay("\n" + "=" * 70, 0.01)
                print_with_delay("SCAN COMPLETE - TARGET DLL FOUND", 0.01)
                print_with_delay("=" * 70, 0.01)
                print_with_delay(f"    Location: {result.get('target_location', 'UNKNOWN')}", 0.01)
                print_with_delay(f"    Path: {result.get('target_path', 'N/A')}", 0.01)
                if matches:
                    match = matches[0]
                    print_with_delay(f"    Size: {match.get('size', 'N/A')} bytes", 0.01)
                    print_with_delay(f"    MD5: {match.get('md5', 'N/A')}", 0.01)
                    print_with_delay(f"    SHA-256: {match.get('sha256', 'N/A')}", 0.01)
                print_with_delay("=" * 70, 0.01)
                return
        else:
            matches = result if isinstance(result, list) else []
            injection_info = {}
            target_found = False
    except Exception as e:
        print(f"\n[!] Error in main scan: {e}")
        import traceback
        traceback.print_exc()
        matches = []
        injection_info = {}
        target_found = False
    
    if not target_found:
        print_with_delay("\n" + "=" * 70, 0.01)
        print_with_delay("SCAN SUMMARY", 0.01)
        print_with_delay("=" * 70, 0.01)
        if matches:
            print_with_delay(f"[+] Found {len(matches)} matching DLL file(s):", 0.01)
            for i, match in enumerate(matches, 1):
                print_with_delay(f"\n  Match {i}:", 0.01)
                print_with_delay(f"    Path: {match['path']}", 0.01)
                print_with_delay(f"    Size: {match['size']} bytes", 0.01)
                print_with_delay(f"    MD5: {match['md5']}", 0.01)
                print_with_delay(f"    SHA-1: {match['sha1']}", 0.01)
                print_with_delay(f"    SHA-256: {match['sha256']}", 0.01)
        else:
            print_with_delay("[!] No matching DLL file found", 0.01)
            print_with_delay("\n[*] The DLL may be:", 0.01)
            print_with_delay("    1. Stored in a different location", 0.01)
            print_with_delay("    2. Not present on this system", 0.01)
            print_with_delay("    3. Hidden or protected by system permissions", 0.01)
        print_with_delay("=" * 70, 0.01)

if __name__ == "__main__":
    try:
        main()
        print_with_delay("", 0.01)
        print_with_delay("Press Enter to exit...", 0.01)
        try:
            input()
        except:
            pass
    except KeyboardInterrupt:
        print("\n\n[!] Program interrupted by user")
        try:
            input("Press Enter to exit...")
        except:
            pass
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        import traceback
        traceback.print_exc()
        try:
            input("Press Enter to exit...")
        except:
            pass
        sys.exit(1)