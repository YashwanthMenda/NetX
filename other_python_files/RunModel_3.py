import pefile
import os
import warnings
import joblib
import numpy as np
from pathlib import Path

warnings.filterwarnings('ignore')


def predicto_3(s):
    modals_dir = Path(__file__).resolve().parent.parent / "Modals_proj"
    fifth_model_path = modals_dir / "fifth_func_model.pkl"
    fifth_column_names_path = modals_dir / "fifth_func_column_names.pkl"

    my_model = joblib.load(fifth_model_path)
    xy = joblib.load(fifth_column_names_path)
    feats = []

    try:
        z = pefile.PE(s)
        funcs_se = set()
        
        if hasattr(z, 'DIRECTORY_ENTRY_IMPORT'):
            try:
                for i in z.DIRECTORY_ENTRY_IMPORT:
                    for j in i.imports:
                        if j.name is not None:
                            try:
                                w = j.name.decode('utf-8', errors='ignore')
                                funcs_se.add(w)
                            except Exception:
                                pass
            except Exception as e:
                print(f"parse incomplete: import directory parsing error ({e})")

        if hasattr(z, 'DIRECTORY_ENTRY_DELAY_IMPORT'):
            try:
                for i in z.DIRECTORY_ENTRY_DELAY_IMPORT:
                    for j in i.imports:
                        if j.name is not None:
                            try:
                                funcs_se.add(j.name.decode('utf-8', errors='ignore'))
                            except Exception:
                                pass
            except Exception:
                pass

        for i in xy:
            if i in funcs_se:
                feats.append(1)
            else:
                feats.append(0)

        probs = my_model.predict_proba(np.array([feats]))

        maino = []
        maino.append(my_model.predict(np.array([feats])))
        maino.append(probs)

        return "code: Success", maino

    except pefile.PEFormatError as e:
        return str(e), [np.array([0]), np.array([[0.5, 0.5]])]
    except Exception as e:
        return str(e), [np.array([0]), np.array([[0.5, 0.5]])]
