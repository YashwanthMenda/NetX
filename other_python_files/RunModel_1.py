import joblib
import pefile as pe
import numpy as np
import warnings
import os
from pathlib import Path

warnings.filterwarnings('ignore')


def predicto_1(s):
    modals_dir = Path(__file__).resolve().parent.parent / "Modals_proj"
    fourth_model_path = modals_dir / "fourth_model.pkl"

    my_model = joblib.load(fourth_model_path)

    mahadict = {}

    with open(s, "rb") as f:
        tem = f.read(1024)
        for i in range(0, min(1024, len(tem))):
            mahadict[i] = int(tem[i])

    feats = []

    for i in range(0, 1024):
        feats.append(mahadict.get(i, 0))

    probs = my_model.predict_proba(np.array([feats]))

    maino = []
    maino.append(my_model.predict(np.array([feats])))
    maino.append(probs)
    return maino
