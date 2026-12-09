import joblib
import pefile
import re
import numpy as np
import warnings
import os
from pathlib import Path


def extract_suspicious_imports(pe_obj):
    check_sus = [
        "CreateProcess", "OpenProcess", "TerminateProcess", "VirtualAllocEx", "WriteProcessMemory",
        "CreateRemoteThread", "LoadLibrary", "GetProcAddress", "FreeLibrary", "RegOpenKey",
        "RegCreateKey", "RegSetValue", "RegDeleteKey", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "SetWindowsHookEx", "CallNextHookEx", "Sleep", "GetTickCount", "CryptEncrypt", "CryptDecrypt",
        "CryptGenKey", "InternetOpen", "InternetOpenUrl", "HttpOpenRequest", "CreateFile", "ReadFile",
        "WriteFile", "DeleteFile", "GetSystemInfo", "sGetVersionEx"
    ]

    suspicious_imports = []
    c = 0
    try:
        if hasattr(pe_obj, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe_obj.DIRECTORY_ENTRY_IMPORT:
                c += 1
                for imp in entry.imports:
                    if imp.name is not None:
                        try:
                            fname = imp.name.decode('utf-8', errors='ignore').strip()
                            if fname in check_sus:
                                suspicious_imports.append(fname)
                        except Exception:
                            pass
    except Exception:
        pass

    return suspicious_imports, c


def header_guy(patho):
    pe = pefile.PE(patho)
    mahadicto = {}

    try:
        for i in pe.DOS_HEADER.dump():
            init_split = re.split(r"[\s\t]", i)
            order = [w for w in init_split if len(w) > 1]
            try:
                temp = order[2]
                ns = "".join(c for c in temp if c.isalnum())
                if ns:
                    mahadicto[ns[0] + "_" + ns[1:]] = int(order[3], 16)
            except Exception:
                pass
    except Exception:
        pass

    try:
        for i in pe.FILE_HEADER.dump():
            init_split = re.split(r"[\s\t]", i)
            order = [w for w in init_split if len(w) > 1]
            try:
                temp = order[2]
                ns = "".join(c for c in temp if c.isalnum())
                if ns:
                    mahadicto[ns] = int(order[3], 16)
            except Exception:
                pass
    except Exception:
        pass

    try:
        for j in pe.OPTIONAL_HEADER.dump():
            init_split = re.split(r"[\s\t]", j)
            order = [w for w in init_split if len(w) > 1]
            try:
                temp = order[2]
                ns = "".join(c for c in temp if c.isalnum())
                if ns:
                    mahadicto[ns] = int(order[3], 16)
            except Exception:
                pass
    except Exception:
        pass

    section_entro = []
    characteristics = []

    try:
        for i in pe.sections:
            w = i.get_entropy()
            section_entro.append(w)
            characteristics.append(i.Characteristics)
    except Exception:
        pass

    if section_entro:
        mahadicto["SectionMinEntropy"] = min(section_entro)
        mahadicto["SectionMaxEntropy"] = max(section_entro)
    else:
        mahadicto["SectionMinEntropy"] = 0
        mahadicto["SectionMaxEntropy"] = 0

    if characteristics:
        mahadicto["SectionMaxChar"] = max(characteristics)
    else:
        mahadicto["SectionMaxChar"] = 0

    suspicious_imp, dire = extract_suspicious_imports(pe)
    mahadicto["SuspiciousImportFunctions"] = len(suspicious_imp)
    mahadicto["DirectoryEntryImport"] = dire

    return mahadicto


def predicto_4(s):
    modals_dir = Path(__file__).resolve().parent.parent / "Modals_proj"
    second_column_names_path = modals_dir / "second_column_names.pkl"
    second_model_path = modals_dir / "second_model.pkl"

    xy = joblib.load(second_column_names_path)
    warnings.filterwarnings("ignore")

    my_model = joblib.load(second_model_path)
    feats = []

    try:
        mahadicto = header_guy(s)

        for i in xy:
            feats.append(mahadicto.get(i, 0))

        probs = my_model.predict_proba(np.array([feats]))

        maino = []
        maino.append(my_model.predict(np.array([feats])))
        maino.append(probs)
        return "code: Success", maino
    except ValueError:
        return "parse incomplete : absence of vital sections of the pe file, indicating obfuscation and malware behaviour", [np.array([1]), np.array([[0.5, 0.5]])]
    except Exception as e:
        return str(e), [np.array([0]), np.array([[0.5, 0.5]])]
