import os
import pefile
from pathlib import Path

current_dir = Path(__file__).resolve().parent

import RunModel_1 as r1
import RunModel_2 as r2
import RunModel_3 as r3
import RunModel_4 as r4
import RunModel_5_ver2 as r5


def get_percentage(probability):
    try:
        probability = float(probability)
        if probability <= 1.0:
            return probability * 100.0
        return probability
    except (ValueError, TypeError):
        return 0.0


def maha_predicto(s):
    global malware
    malware = False
    majority_pred = 0

    s_path = Path(s)
    file_name = s_path.name
    print("file name : ", file_name)

    if file_name.lower().endswith(".dll"):
        p4_template = "The prediction is generated through a comprehensive analysis of the file's sections, imported Dynamic Link Libraries (DLLs), and Optional Header. The identified file is {prediction} with a confidence level of {perc:.2f}%."

        err_4, p4 = r4.predicto_4(s)

        if p4[0][0] == 0:
            pred_str = "BENIGN or GOODWARE"
            perc_val = get_percentage(p4[1][0][0])
        else:
            pred_str = "MALWARE"
            perc_val = get_percentage(p4[1][0][1])

        p4_txt = p4_template.format(prediction=pred_str, perc=perc_val)
        dll_info_txt = "Note: DLL binaries are evaluated via Model 4 (PE Headers & Section Entropy Analysis)."

        return [p4[0][0], dll_info_txt, dll_info_txt, dll_info_txt, p4_txt, dll_info_txt]

    else:
        p1_txt = "According to the byte header model, the analyzed file is predicted to be {prediction} with a confidence level of {perc:.2f}%. This model examines the initial 1024 bytes of the PE header."
        p2_txt = "This classifier thoroughly analyzes key sections, including the entire PE header and section entropies. The identified file is predicted to be {prediction} with a confidence level of {perc:.2f}%."
        p3_txt = "The classification is determined by analyzing the imported DLL calls and functions of the PE file. The identified file is predicted to be {prediction} with a confidence level of {perc:.2f}%."
        p4_txt = "The prediction is generated through a comprehensive analysis of the file's sections, imported Dynamic Link Libraries (DLLs), and Optional Header. The identified file is {prediction} with a confidence level of {perc:.2f}%."
        p5_txt = "This model evaluates initialized data size and core code section virtual memory metrics. The predicted file is '{prediction}' with a confidence level of {perc:.2f}%."

        try:
            p1 = r1.predicto_1(s)
            err_2, p2 = r2.predicto_2(s)
            err_3, p3 = r3.predicto_3(s)
            err_4, p4 = r4.predicto_4(s)
            p5 = r5.predicto_5(s)

            preds = [int(p1[0][0]), int(p2[0][0]), int(p3[0][0]), int(p4[0][0]), int(p5[0][0])]
            majority_pred = max(preds, key=preds.count)
            print("Individual Model Predictions [M1..M5]:", preds)

            if majority_pred == 1:
                if preds.count(1) == 3:
                    majority_pred = 2
                malware = True
            else:
                malware = False

            print("Majority Decision Code:", majority_pred)

            try:
                if p1[0][0] == 0:
                    p1_txt = p1_txt.format(prediction="BENIGN or GOODWARE", perc=get_percentage(p1[1][0][0]))
                else:
                    p1_txt = p1_txt.format(prediction="MALWARE", perc=get_percentage(p1[1][0][1]))
            except Exception:
                p1_txt = "Model 1 analysis incomplete."

            try:
                if p2[0][0] == 0:
                    p2_txt = p2_txt.format(prediction="BENIGN or GOODWARE", perc=get_percentage(p2[1][0][0]))
                else:
                    p2_txt = p2_txt.format(prediction="MALWARE", perc=get_percentage(p2[1][0][1]))
            except Exception:
                p2_txt = "Model 2 analysis incomplete."

            try:
                if p3[0][0] == 0:
                    p3_txt = p3_txt.format(prediction="BENIGN or GOODWARE", perc=get_percentage(p3[1][0][0]))
                else:
                    p3_txt = p3_txt.format(prediction="MALWARE", perc=get_percentage(p3[1][0][1]))
            except Exception:
                p3_txt = "Model 3 analysis incomplete."

            try:
                if p4[0][0] == 0:
                    p4_txt = p4_txt.format(prediction="BENIGN or GOODWARE", perc=get_percentage(p4[1][0][0]))
                else:
                    p4_txt = p4_txt.format(prediction="MALWARE", perc=get_percentage(p4[1][0][1]))
            except Exception:
                p4_txt = "Model 4 analysis incomplete."

            try:
                if p5[0][0] == 0:
                    p5_txt = p5_txt.format(prediction="BENIGN or GOODWARE", perc=get_percentage(p5[1][0][0]))
                else:
                    p5_txt = p5_txt.format(prediction="MALWARE", perc=get_percentage(p5[1][0][1]))
            except Exception:
                p5_txt = "Model 5 analysis incomplete."

        except Exception as e:
            print("ERROR PARSING FILE:", e)

        tot = [majority_pred, p1_txt, p2_txt, p3_txt, p4_txt, p5_txt]
        return tot
