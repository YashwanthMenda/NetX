import joblib
import pefile
import numpy as np
import warnings
import os
from pathlib import Path

warnings.filterwarnings('ignore')


def predicto_5(s):
    modals_dir = Path(__file__).resolve().parent.parent / "Modals_proj"
    first_model_path = modals_dir / "first_model.pkl"
    first_column_names_path = modals_dir / "first_column_names.pkl"

    xy = joblib.load(first_column_names_path)[:4]
    my_model = joblib.load(first_model_path)
    secs = ('.code', '.text')

    pe_obj = pefile.PE(s)
    main_feat = {}

    try:
        main_feat["size_of_data"] = float(int(hex(pe_obj.OPTIONAL_HEADER.SizeOfInitializedData), 16))
    except Exception:
        main_feat["size_of_data"] = 0.0

    try:
        for i in pe_obj.sections:
            try:
                sec_name = i.Name.decode('utf-8', errors='ignore').strip('\x00')
                if sec_name.startswith(secs):
                    main_feat["virtual_address"] = float(int(hex(i.VirtualAddress), 16))
                    main_feat["virtual_size"] = float(int(hex(i.Misc_VirtualSize), 16))
                    main_feat["entropy"] = float(i.get_entropy())
            except Exception:
                pass
    except Exception:
        pass

    for i in xy:
        if i not in main_feat:
            main_feat[i] = 0.0

    feats = []
    for i in xy:
        feats.append(main_feat.get(i, 0.0))

    probs = my_model.predict_proba(np.array([feats]))

    maino = []
    maino.append(my_model.predict(np.array([feats])))
    maino.append(probs)
    return maino
