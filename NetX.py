import os
import sys
from pathlib import Path


current_dir = os.path.dirname(os.path.abspath(__file__))


other_python_files_path = os.path.join(current_dir, 'other_python_files')
sys.path.append(other_python_files_path)



import flet as ft 
import time
import threading
from other_python_files import PE_file_extraction as PE_file_extraction
from other_python_files import combinatrix2a as combinatrix2a
import sys
from other_python_files import RunModel_1 as RunModel_1
import warnings
from other_python_files import wifi_detect as wifi_detect
from Portscan_final import runner as runner


Analysing_condition=True

warnings.filterwarnings("ignore")
def main(page:ft.Page):    
    page.title="NetX"
    page.vertical_alignment="center"
    page.horizontal_alignment="center"
    page.window_min_width=600
    page.window_min_height=600
    page.window_center=True
    dir=os.getcwd()  
    copy=dir
    for i in range(len(copy)):
        if(copy[i]=="/" and copy[i+1]=="/"):
            dir+="//"
            break
        elif (copy[i]=="\\" and copy[i+1]=="\\"):
            dir+="\\\\"
            break
        elif(copy[i]=="/" and copy[i+1]!="/"):
            dir+="/"
            break
        elif (copy[i]=="\\" and copy[i+1]!="\\"):
            dir+="\\"
            break
        
           
    virus=[]
    virus_dic={}
    def delete_virus(e):
        for i in cl.controls:
            if (i.value==True):
                virus.append(virus_dic[i.label])
            else:
                continue

        if virus!=[]:
            for i in virus:
                os.remove(i)
            
            popup_continer_1.width=600
            popup_continer_1.height=230
            popup_continer_1.bgcolor="green24"
            popup_continer_1.content=ft.Container(
                ft.Text("""Congratulations! Your system is now secure.\n(Name of application) has successfully detected and removed a potential threat from your computer.\nYour safety and privacy are our top priorities.\nIf you have any further concerns or questions, feel free to contact our support team.\nThank you for using (Name of application) to keep your system protected!
                        """,weight=ft.FontWeight.W_600,size=15),
                width=600,
                height=230,
            )

        else:
            popup_continer_1.width=400
            popup_continer_1.height=200
            popup_continer_1.bgcolor="red24"
            popup_continer_1.content=ft.Container(
                ft.Text("""No Files Selected\nVirus is Still In Your System
                        """,weight=ft.FontWeight.W_700,size=15,text_align="center"),
                width=600,
                height=230,
                alignment=ft.alignment.center
            )           
           
        page.update()
        time.sleep(5)
        virus.clear()
        cl.controls.clear()
        popup_continer_1.height=0
        popup_continer_1.width=230
        page.update()
        time.sleep(1)
        inside_scan.height=230    
        j=0.1
        for i in range(10):
            scan_animation_button.opacity=j
            page.update()
            j+=0.1
            time.sleep(0.11)
        page.update()
    
    def delete_file(e):
        
        if(cl_2.controls[0].value==True):
            virus.append(virus_dic[cl_2.controls[0].label])
        
        if virus!=[] :
            for i in virus:
                os.remove(i)
            popup_continer_2.width=600
            popup_continer_2.height=230
            popup_continer_2.bgcolor="green24"
            popup_continer_2.content=ft.Container(
                ft.Column(controls=[
                    ft.Text("""𝐂𝐨𝐧𝐠𝐫𝐚𝐭𝐮𝐥𝐚𝐭𝐢𝐨𝐧𝐬! 𝗬𝗼𝘂𝗿 𝘀𝘆𝘀𝘁𝗲𝗺 𝗶𝘀 𝗻𝗼𝘄 𝘀𝗲𝗰𝘂𝗿𝗲.\n\n(Name of application) has successfully detected and removed a potential threat from your computer.\n\nYour safety and privacy are our top priorities.\nIf you have any further concerns or questions, feel free to contact our support team.\n\nThank you for using (𝗡𝗮𝗺𝗲 𝗼𝗳 𝗮𝗽𝗽𝗹𝗶𝗰𝗮𝘁𝗶𝗼𝗻) to keep your system protected!
                            """,weight=ft.FontWeight.W_500,size=19),
                ],scroll=ft.ScrollMode.ALWAYS,expand=True),
                width=600,
                height=400,
                alignment=ft.alignment.center,
                
            
            )
            page.update()
            time.sleep(2)
            
        else:
            print()
            print(virus)
            print()
            popup_continer_2.width=600
            popup_continer_2.height=230
            file_main_image.height=0
            popup_continer_2.bgcolor="red24"
            popup_continer_2.content=ft.Container(
                ft.Text("""No Files Selected\nVirus is Still In Your System
                        """,weight=ft.FontWeight.W_700,size=15,text_align="center"),
                width=600,
                height=230,
                alignment=ft.alignment.center
            )
            page.update()
        
        time.sleep(3)
        popup_continer_2.height=0
        
        popup_continer_2.width=400
        
        page.update()
        
        popup_continer_2.expand=False
        
        popup_continer_2.height=0
        time.sleep(0.7)
        file_main_image.height=50
        file_select_button.opacity=1.0
        upload_button.opacity=1.0
        file_content.height=570
        file_content.expand=True
        virus.clear()
        cl_2.controls.clear()
        page.update()
    
    def stay_virus(e):
        popup_continer_1.height=0
        popup_continer_1.width=230
        page.update()
        time.sleep(0.9)
        inside_scan.height=230
        j=0.1
        virus.clear()
        cl.controls.clear()
        for i in range(10):
            scan_animation_button.opacity=j
            page.update()
            j+=0.1
            time.sleep(0.11)
        page.update()
    
    def stay_file(e):
        popup_continer_2.width=600
        popup_continer_2.height=230
        file_main_image.height=0
        popup_continer_2.bgcolor="red24"
        popup_continer_2.content=ft.Container(
            ft.Column(controls=[
                ft.Text("""        *Warning*         
                        """,weight=ft.FontWeight.W_900,size=30,text_align=ft.alignment.center),
                ft.Text("""   Virus is Still in your Computer 
                        """,weight=ft.FontWeight.W_500,size=20,text_align="center"),
            ],alignment=ft.MainAxisAlignment.CENTER
            ),
            width=600,
            height=230,
            alignment=ft.alignment.center
        )
        page.update()
    
        time.sleep(3)
        popup_continer_2.height=0
        file_main_image.height=60
        popup_continer_2.width=500
        
        page.update()
        
        popup_continer_2.expand=False
        
        popup_continer_2.height=0
        file_main_image.height=60
        time.sleep(0.7)
        file_select_button.opacity=1.0
        upload_button.opacity=1.0
        file_content.height=570
        file_content.expand=True
        virus.clear()
        cl_2.controls.clear()
        
        acc_model_1.value="According to model 1 "
        acc_model_2.value="According to model 2 "
        acc_model_3.value="According to model 3 "
        acc_model_4.value="According to model 4 "
        acc_model_5.value="According to model 5 "
        acc_model_1.expand=True
        acc_model_2.expand=True
        acc_model_3.expand=True
        acc_model_4.expand=True
        acc_model_5.expand=True
        model_info_button_1.border_radius=10
        model_info_button_2.border_radius=10
        model_info_button_3.border_radius=10
        model_info_button_4.border_radius=10
        model_info_button_5.border_radius=10
        model_info_button_1.margin=ft.margin.only(right=0)
        model_info_button_2.margin=ft.margin.only(right=0)
        model_info_button_3.margin=ft.margin.only(right=0)
        model_info_button_4.margin=ft.margin.only(right=0)
        model_info_button_5.margin=ft.margin.only(right=0)
        model_info_button_1.padding=0
        model_info_button_2.padding=0
        model_info_button_3.padding=0
        model_info_button_4.padding=0
        model_info_button_5.padding=0
        page.update()
        
    cl = ft.Column(
            spacing=10,
            width=700,
            expand=True,
            scroll=ft.ScrollMode.ALWAYS,
            alignment=ft.MainAxisAlignment.CENTER
        )
    
    cl_2 = ft.Column(
            spacing=10,
            width=700,
            expand=True,
            scroll=ft.ScrollMode.ALWAYS,
            alignment=ft.MainAxisAlignment.CENTER
        )

    
    delete_button=ft.Container(ft.Column(controls=[

        ft.Container(ft.Row(controls=[ft.Container(width=5),ft.Text("Do you want to Delete the \"Virus\" files",width=600,color="white",weight=ft.FontWeight.W_500)]),width=600),
        ft.Row(controls=[ft.ElevatedButton("Yes",on_click=delete_virus,color="Green",width=160),ft.ElevatedButton("No",on_click=stay_virus,color="Red",width=160)],alignment=ft.MainAxisAlignment.SPACE_AROUND)],spacing=4,),
        width=600,height=70,alignment=ft.alignment.center,blur=ft.Blur(10, 0, ft.BlurTileMode.MIRROR),bgcolor="white12",padding=5,border_radius=10
    )
    delete_button_2=ft.Container(ft.Column(controls=[
        ft.Container(ft.Row(controls=[ft.Container(width=5),ft.Text("Do you want to Delete the \"Virus\" file",width=600,color="white",weight=ft.FontWeight.W_500)]),width=600),
        ft.Row(controls=[ft.ElevatedButton("Yes",on_click=delete_file,color="Green",width=160),ft.ElevatedButton("No",on_click=stay_file,color="Red",width=160)],alignment=ft.MainAxisAlignment.SPACE_AROUND)],spacing=4,),
        width=600,height=70,alignment=ft.alignment.center,blur=ft.Blur(10, 0, ft.BlurTileMode.MIRROR),bgcolor="white12",padding=5,border_radius=10
    )
    
            
    
################################################ File Picker ################################################################### 

    def animate_popup_1():
        scan_animation_button.content=ft.Stack(controls=[scan_button])
        scan_button.content=scan_1
        scan_button.on_click=animate
        scan_button.alignment=ft.alignment.center
        scan_animation_button.opacity=0
        page.update()
        

        
        if(cl==[]):
            popup_continer_1.bgcolor="green"
            inside_scan.height=0
            popup_continer_1.content=ft.Text("CONGRAGULATIONS, We didn't Found any virus in this File")
            popup_continer_1.height=260
            popup_continer_1.width=600
            page.update()
            time.sleep(5)
            popup_continer_1.height=0
            popup_continer_1.width=230
            page.update()
            time.sleep(1)
            page.update()
            inside_scan.height=230
            j=0.1
            for i in range(10):
                scan_animation_button.opacity=j
                page.update()
                j+=0.1
                time.sleep(0.11)
            page.update()
        
        else:
            popup_continer_1.bgcolor="red"
            inside_scan.height=0
            popup_continer_1.content=ft.Column(controls=[
                ft.Container(ft.Text("Virus Has Detected In Your System",text_align="center",color="white",width=600),width=600,border_radius=3,height=20),cl,delete_button
            ])
            popup_continer_1.height=350
            popup_continer_1.width=600
            page.update()
            
        page.update()
    
    ###################################### pop 2 ######################################
    model_detail_1 = ft.Text("", color="white", size=12, selectable=True)
    model_detail_2 = ft.Text("", color="white", size=12, selectable=True)
    model_detail_3 = ft.Text("", color="white", size=12, selectable=True)
    model_detail_4 = ft.Text("", color="white", size=12, selectable=True)
    model_detail_5 = ft.Text("", color="white", size=12, selectable=True)

    card_detail_1 = ft.Container(content=model_detail_1, visible=False, bgcolor="#1e272e", border_radius=8, padding=10, width=450, margin=ft.margin.only(bottom=5))
    card_detail_2 = ft.Container(content=model_detail_2, visible=False, bgcolor="#1e272e", border_radius=8, padding=10, width=450, margin=ft.margin.only(bottom=5))
    card_detail_3 = ft.Container(content=model_detail_3, visible=False, bgcolor="#1e272e", border_radius=8, padding=10, width=450, margin=ft.margin.only(bottom=5))
    card_detail_4 = ft.Container(content=model_detail_4, visible=False, bgcolor="#1e272e", border_radius=8, padding=10, width=450, margin=ft.margin.only(bottom=5))
    card_detail_5 = ft.Container(content=model_detail_5, visible=False, bgcolor="#1e272e", border_radius=8, padding=10, width=450, margin=ft.margin.only(bottom=5))

    btn_text_1 = ft.Text("Click to View", color="white", size=11, weight=ft.FontWeight.BOLD)
    btn_text_2 = ft.Text("Click to View", color="white", size=11, weight=ft.FontWeight.BOLD)
    btn_text_3 = ft.Text("Click to View", color="white", size=11, weight=ft.FontWeight.BOLD)
    btn_text_4 = ft.Text("Click to View", color="white", size=11, weight=ft.FontWeight.BOLD)
    btn_text_5 = ft.Text("Click to View", color="white", size=11, weight=ft.FontWeight.BOLD)

    def toggle_card_1(e):
        card_detail_1.visible = not card_detail_1.visible
        btn_text_1.value = "Close" if card_detail_1.visible else "Click to View"
        page.update()

    def toggle_card_2(e):
        card_detail_2.visible = not card_detail_2.visible
        btn_text_2.value = "Close" if card_detail_2.visible else "Click to View"
        page.update()

    def toggle_card_3(e):
        card_detail_3.visible = not card_detail_3.visible
        btn_text_3.value = "Close" if card_detail_3.visible else "Click to View"
        page.update()

    def toggle_card_4(e):
        card_detail_4.visible = not card_detail_4.visible
        btn_text_4.value = "Close" if card_detail_4.visible else "Click to View"
        page.update()

    def toggle_card_5(e):
        card_detail_5.visible = not card_detail_5.visible
        btn_text_5.value = "Close" if card_detail_5.visible else "Click to View"
        page.update()

    model_info_button_1 = ft.Container(content=btn_text_1, on_click=toggle_card_1, width=105, height=28, border_radius=14, bgcolor="#3498db", alignment=ft.alignment.center)
    model_info_button_2 = ft.Container(content=btn_text_2, on_click=toggle_card_2, width=105, height=28, border_radius=14, bgcolor="#3498db", alignment=ft.alignment.center)
    model_info_button_3 = ft.Container(content=btn_text_3, on_click=toggle_card_3, width=105, height=28, border_radius=14, bgcolor="#3498db", alignment=ft.alignment.center)
    model_info_button_4 = ft.Container(content=btn_text_4, on_click=toggle_card_4, width=105, height=28, border_radius=14, bgcolor="#3498db", alignment=ft.alignment.center)
    model_info_button_5 = ft.Container(content=btn_text_5, on_click=toggle_card_5, width=105, height=28, border_radius=14, bgcolor="#3498db", alignment=ft.alignment.center)
     
    def animate_popup_2(pridict, filelocation):
        global pop_message
        cl_2.controls.clear()

        # Reset card states
        for c in [card_detail_1, card_detail_2, card_detail_3, card_detail_4, card_detail_5]:
            c.visible = False
        btn_text_1.value = "Click to View"
        btn_text_2.value = "Click to View"
        btn_text_3.value = "Click to View"
        btn_text_4.value = "Click to View"
        btn_text_5.value = "Click to View"

        model_detail_1.value = str(pridict[1]) if (isinstance(pridict, (list, tuple)) and len(pridict) > 1) else (str(pridict[1]) if isinstance(pridict, dict) and 1 in pridict else "Model 1 analysis unavailable.")
        model_detail_2.value = str(pridict[2]) if (isinstance(pridict, (list, tuple)) and len(pridict) > 2) else (str(pridict[2]) if isinstance(pridict, dict) and 2 in pridict else "Model 2 analysis unavailable.")
        model_detail_3.value = str(pridict[3]) if (isinstance(pridict, (list, tuple)) and len(pridict) > 3) else (str(pridict[3]) if isinstance(pridict, dict) and 3 in pridict else "Model 3 analysis unavailable.")
        model_detail_4.value = str(pridict[4]) if (isinstance(pridict, (list, tuple)) and len(pridict) > 4) else (str(pridict[4]) if isinstance(pridict, dict) and 4 in pridict else "Model 4 analysis unavailable.")
        model_detail_5.value = str(pridict[5]) if (isinstance(pridict, (list, tuple)) and len(pridict) > 5) else (str(pridict[5]) if isinstance(pridict, dict) and 5 in pridict else "Model 5 analysis unavailable.")

        temp = filelocation
        fname = os.path.basename(temp) if temp else ""

        title_color = "white" if pridict[0] != 2 else "#2b2b2b"

        models = [
            ("Model 1: Byte Signature", model_info_button_1, card_detail_1),
            ("Model 2: PE Header & Entropy", model_info_button_2, card_detail_2),
            ("Model 3: API Function Imports", model_info_button_3, card_detail_3),
            ("Model 4: Structural Metrics", model_info_button_4, card_detail_4),
            ("Model 5: Code Section Metrics", model_info_button_5, card_detail_5),
        ]

        if pridict[0] == 0:
            cl_2.controls.append(ft.Text(f"File: {fname} (Safe)", weight=ft.FontWeight.W_700, color="white", size=15))
        elif pridict[0] == 2:
            virus_dic[fname] = temp
            cl_2.controls.append(ft.Checkbox(label=f"File: {fname} (Suspicious)", value=True))
        else:
            virus_dic[fname] = temp
            cl_2.controls.append(ft.Checkbox(label=f"File: {fname} (Malware)", value=True, check_color="black"))

        cl_2.controls.append(ft.Container(height=8))

        for name, btn, card in models:
            m_title = ft.Text(name, weight=ft.FontWeight.W_700, color=title_color, size=13, no_wrap=True)
            row = ft.Container(
                content=ft.Row(controls=[m_title, btn], alignment=ft.MainAxisAlignment.SPACE_BETWEEN),
                width=450,
                padding=ft.padding.symmetric(vertical=4)
            )
            cl_2.controls.append(row)
            cl_2.controls.append(card)

        if pridict[0] == 0:
            def close_green_popup(e):
                popup_continer_2.height = 0
                file_main_image.height = 60
                file_select_button.opacity = 1.0
                upload_button.opacity = 1.0
                file_content.height = 570
                file_content.expand = True
                cl_2.controls.clear()
                page.update()

            close_btn = ft.ElevatedButton("Done / Close Results", on_click=close_green_popup, color="Green", width=220)

            popup_continer_2.bgcolor = "green"
            popup_continer_2.height = 570
            file_content.expand = False
            file_content.height = 0
            file_main_image.height = 0
            popup_continer_2.content = ft.Column(controls=[
                ft.Container(ft.Text("Congratulations! File is Safe: No virus or malware detected by our models.", text_align="center", color="white", width=600, weight=ft.FontWeight.W_700), width=600, border_radius=3, height=25),
                cl_2,
                ft.Row([close_btn], alignment=ft.MainAxisAlignment.CENTER),
            ], scroll=ft.ScrollMode.AUTO)
            page.update()

        elif pridict[0] == 2:
            popup_continer_2.bgcolor = "#ebeb0c"
            popup_continer_2.height = 570
            file_content.expand = False
            file_content.height = 0
            file_main_image.height = 0
            popup_continer_2.content = ft.Column(controls=[
                ft.Container(ft.Text("Suspicious file : This might be a virus; inconclusive analysis by our models\n with the slightest margins, indicates that it is a virus.", text_align="center", color="#2b2b2b", width=600), width=600, border_radius=3, height=35),
                cl_2,
                delete_button_2,
            ], scroll=ft.ScrollMode.AUTO)
            page.update()
            time.sleep(0.5)
            popup_continer_2.expand = True
            file_select_button.opacity = 0
            upload_button.opacity = 0
        else:
            popup_continer_2.bgcolor = "red"
            popup_continer_2.height = 570
            file_content.expand = False
            file_content.height = 0
            file_main_image.height = 0
            popup_continer_2.content = ft.Column(controls=[
                ft.Container(ft.Text("Virus Has Detected In This File", text_align="center", color="white", width=600), width=600, border_radius=3, height=25),
                cl_2,
                delete_button_2,
            ], scroll=ft.ScrollMode.AUTO)
            page.update()
            time.sleep(0.5)
            popup_continer_2.expand = True
            file_select_button.opacity = 0
            upload_button.opacity = 0

        page.update()
        
        ###################################### pop 2 completed ######################################
 
    global file_loactions
    file_loactions=[]
    
    def file_detect(e):
        global file_loactions
        global pridict
        upload_button.disabled=True
        upload_button.bgcolor="#dddddd"
        upload_button.content.color="black"
        upload_button.content=ft.Text("Loading...",text_align=ft.alignment.center,color="black")
        page.update()
        print()
        print(file_loactions)
    
        pridict=combinatrix2a.maha_predicto(file_loactions[0])
        animate_popup_2(pridict,file_loactions[0])
        upload_button.content=ft.Text("Upload",text_align=ft.alignment.center,color="black")
        page.update()
        file_loactions.clear()
        
        # changes done here 2
  
    def dialog_picker(e:ft.FilePickerResultEvent):
        global file_loactions
        if e.files is None:
            upload_button.disabled=True 
            page.update()
        else :
            upload_button.disabled=False
            upload_button.bgcolor="#4CAF50"
            upload_button.content.color="#FFFFFF"
            page.update()
        for i in e.files or []:
            file_loactions.append(i.path)
        page.update()
    
    pop_message=ft.Text()
   
    popup_continer_1=ft.Container(content=pop_message,width=230,height=0,animate=ft.Animation(1000,"bounceOut"),alignment=ft.alignment.center,blur=5,bgcolor="green",padding=12)
   
    popup_continer_2=ft.Container(content=pop_message,width=500,height=0,animate=ft.Animation(600,"bounceOut"),alignment=ft.alignment.center,blur=5,bgcolor="green",padding=12)    
    file_picker = ft.FilePicker(on_result=dialog_picker)
    
    page.overlay.append(file_picker) #it will pop up the file selection window without distrubing page layout
    page.update()
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    file_f_png = os.path.join(current_dir, "images_proj\\file_f.png")  
    
    file_select_button=ft.Container(content=ft.Row(controls=[ft.Container(ft.Image(src=file_f_png,width=30,height=30,fit=ft.ImageFit.CONTAIN),width=30,height=30,margin=ft.margin.only(left=15)),ft.Text("Select a File",text_align=ft.alignment.center)]),on_click=lambda _: file_picker.pick_files(allow_multiple=True),height=40,width=180,bgcolor="#3498db",alignment=ft.alignment.center,border_radius=15,margin=ft.margin.only(left=170,right=170))
    
    file_upload= os.path.join(current_dir, "images_proj\\file_upload.png")  
    upload_button=ft.Container(content=ft.Row(controls=[ft.Container(ft.Image(file_upload,width=40,height=40,fit=ft.ImageFit.CONTAIN),width=40,height=40,margin=ft.margin.only(left=17)),ft.Text("Upload",text_align=ft.alignment.center,color="black")]),on_click=file_detect,height=40,width=180,disabled=True,bgcolor="#dddddd",alignment=ft.alignment.center,border_radius=15,margin=ft.margin.only(left=170,right=170))
    
    file_m_png = os.path.join(current_dir, "images_proj\\file_M.png")
    #changes_done here
    file_image=url_image2=ft.Container(ft.Image(src=file_m_png,width=300,height=250,fit=ft.ImageFit.CONTAIN),alignment=ft.alignment.center,width=300,height=250,margin=ft.margin.only(left=100,top=5,bottom=10))
    file_content=ft.Container(ft.Column(controls=[file_image,ft.Container(ft.Column(controls=[file_select_button,upload_button],spacing=10,width=500,height=100,alignment=ft.MainAxisAlignment.CENTER),width=500,height=100,margin=ft.margin.only(bottom=100),alignment=ft.alignment.center)],alignment=ft.MainAxisAlignment.SPACE_EVENLY,width=500,height=1200,scroll=ft.ScrollMode.AUTO),width=500,height=600,expand=True,alignment=ft.alignment.center,bgcolor="#4A6572")
    
    file_text_png = os.path.join(current_dir, "images_proj\\file_text.png")
    file_main=ft.Container(ft.Image(src=file_text_png,width=80,height=100,fit=ft.ImageFit.CONTAIN),width=60,height=100,margin=ft.margin.only(left=125,right=5))
    file_main_image=ft.Container(ft.Row(controls=[file_main,ft.Text("FileArmor",text_align="center",size=35,weight=ft.FontWeight.W_500)]),alignment=ft.alignment.center_left,width=500,animate=ft.Animation(600,"bounceOut"),height=60,bgcolor="#405762")
    file_picker_content=ft.Container(
        ft.Column(controls=[popup_continer_2,
                            file_main_image,
                            file_content
            ]),
        expand=True,
        padding=ft.padding.only(top=30,bottom=30),
        alignment=ft.alignment.center,
        
    )
    
################################################ Thread 1 ################################################################### 
    global arg1
    arg1=True
    


# Create an event
    stop_event = threading.Event()
    def thread1():
        global arg1
        scan_bg.padding = 195
        while not stop_event.is_set():
            scan_bg.rotate.angle += 1
            page.update()
            time.sleep(0.07)
        
################################################ Thread 2 ##################################################################         
    global size
    global percentage
    global progress
    
    def thread2():
        file_paths=PE_file_extraction.extract_file_paths()
        scan_button.disabled=True
        size=len(file_paths)
       
        percentage=0
        progress=1
        
        complete=0

        while(percentage!=100):
            
            percentage=int((progress/size)*100)
            
            num=ft.Text(percentage,size=30,weight=ft.FontWeight.W_900)
            pridict=RunModel_1.predicto_1(file_paths[complete])
            
            scan_button.content= ft.Container(
                ft.Stack(controls=[
                        ft.Container(
                            ft.Container(
                                width=200,height=200,
                                gradient=ft.LinearGradient(
                                                begin=ft.alignment.top_center,
                                                end=ft.alignment.bottom_center,
                                                colors=[ft.colors.BLUE, ft.colors.YELLOW],
                                ),shape=ft.BoxShape.CIRCLE
                                        
                                        ),alignment=ft.alignment.center
                        ),
                        ft.Container(ft.Row(controls=[ft.Text(" ",size=5),num,ft.Text("%",size=30,weight=ft.FontWeight.W_900)],alignment=ft.MainAxisAlignment.CENTER),alignment=ft.alignment.bottom_center,padding=ft.padding.only(bottom=93)),
                    
                ]),
            alignment=ft.alignment.bottom_left
            )
            progress=progress+1
            
            page.update()
            
            if pridict[0][0]==1:
                print(file_paths[complete])
                pridict2=combinatrix2a.maha_predicto(str(file_paths[complete]))
                if(pridict2[0]==1):
                    temp=file_paths[complete]
                    temp1=str(temp).split("/")
                    virus_dic[temp1[-1]]=temp
                    
                    cl.controls.append(ft.Checkbox(label=temp1[-1], value=True))
            complete=complete+1
            
            page.update()
            
        global arg1
        
        time.sleep(1)
        stop_event.set()
        animate_popup_1()
        scan_button.disabled=False
        page.update()
    
 #######################################################################################################################   
    def animate(e):
        scan_animation_button.content=ft.Stack(controls=[scan_bg,scan_button])
        page.update()
        threading.Thread(target=thread1).start()
        threading.Thread(target=thread2).start()

        page.update()

    #/////////////////////////
        
    scan_1=ft.Container(ft.Stack(
        controls=[ #on strat page scan 1st scan button
        ft.Container(
            ft.Container(           #scan inside color
                width=200,height=200,
                gradient=ft.LinearGradient(
                                begin=ft.alignment.top_center,
                                end=ft.alignment.bottom_center,
                                colors=[ft.Colors.BLUE, ft.Colors.YELLOW],
                ),shape=ft.BoxShape.CIRCLE
                         
                         ),alignment=ft.alignment.center),
        ft.Container(
            ft.Text("SCAN",size=30,weight=ft.FontWeight.W_500),alignment=ft.alignment.center,padding=70)
        ]),alignment=ft.alignment.center
    )
    
    #/////////////////////////
    
    scan_button=ft.Container(
        
        scan_1,on_click=animate,alignment=ft.alignment.center
    )
   
    #/////////////////////////
    scan_bg=ft.Container(
            gradient=ft.SweepGradient(
            center=ft.alignment.center,
                colors=[
                    "red",
                    "0xFF4285F4",
                    "red"
                
                ]),
        rotate=ft.Rotate(0, alignment=ft.alignment.center),
        animate_rotation=ft.Animation(300, ft.AnimationCurve.BOUNCE_IN_OUT),
        shape=ft.BoxShape.CIRCLE,
        )
     #/////////////////////////
     
    scan_animation_button=ft.Container(ft.Stack(controls=[scan_button]))

    #/////////////////////////
    inside_scan=ft.Container(scan_animation_button,width=230,height=230)
    scan=ft.Container(ft.Column(controls=[popup_continer_1,inside_scan],alignment=ft.MainAxisAlignment.CENTER),width=1980,height=1080,expand=True,alignment=ft.alignment.center)
    
    #/////////////////////////######  network page content ######/////////////////////////)
    
    
    def Analysing():
        global Analysing_condition
        a="Analyzing"
        b=" Analyzing."
        c="  Analyzing.."
        d="   Analyzing..."
        e="    Analyzing...."
        al=[a,b,c,d,e]
        i=0
        network_analysis.bgcolor="#dddddd"
        page.update()
        while(Analysing_condition):
            network_analysis.content=ft.Text(al[i%5],color="black")
            time.sleep(0.4)
            page.update()
            i+=1
        print("loop exited")
        network_analysis.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
        network_analysis.bgcolor="#dddddd"
        network_analysis.border_radius=20
        page.update()
        time_1.value=""
        network_analysis.margin=ft.margin.only(left=120,right=120)
        network_analysis.disabled=True
        network_analysis.padding=0
        page.update()    
        return
    def thread3():
        global num
        num=True
        while(num):
            tan=0
            while(wifi_detect.check_and_print_wifi_status()!="connected" and num==True):
                popup_continer_3.content=ft.Text("Wifi Not Connected")
                Newtwork_heading.height=0
                popup_continer_3.height=50
                popup_continer_3.bgcolor="red24"
                network_analysis.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
                network_analysis.bgcolor="#dddddd"
                network_analysis.alignment=ft.alignment.center
                network_analysis.border_radius=20
                network_analysis.margin=ft.margin.only(left=120,right=120)
                network_analysis.disabled=True
                network_analysis.bgcolor="#dddddd"
                page.update()
                page.update()
                tan=1
               
            if(tan==1):
                popup_continer_3.content=ft.Text("Wi-Fi Connected Please Re-Analysis")
                popup_continer_3.height=50
                Newtwork_heading.height=0
                popup_continer_3.bgcolor="green24"
                page.update()
                time_1.error_text=None
                time_1.helper_text=None
                network_analysis.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
                network_analysis.bgcolor="#dddddd"
                network_analysis.alignment=ft.alignment.center
                network_analysis.border_radius=20
                network_analysis.margin=ft.margin.only(left=120,right=120)
                network_analysis.disabled=True
                network_analysis.bgcolor="#dddddd"
                page.update()
                num=False
                global Analysing_condition
                Analysing_condition=False
                page.update()

                
        time.sleep(2)
        popup_continer_3.height=0
        page.update()
        Newtwork_heading.height=60
        print("hello 1")
        page.update()
    num=True
    #### wifi detect complete  ###
    def network_check(e):
        global Analysing_condition
        time_1.error_text = None
        wifi_status = wifi_detect.check_and_print_wifi_status()
        if wifi_status == "connected":
            network_analysis.content = ft.Text("Analyzing", color="black", text_align="center")
            network_analysis.padding = ft.padding.only(right=18)
            network_analysis.alignment = ft.alignment.center
            page.update()

            def run_network_task():
                global num, Analysing_condition
                threading.Thread(target=thread3).start()
                threading.Thread(target=Analysing).start()

                duration = time_1.value
                network_res = runner.network_run(duration)
                num = False
                Analysing_condition = False

                if isinstance(network_res, tuple):
                    network, captured_ports = network_res
                else:
                    network, captured_ports = network_res, []

                ports_str = ", ".join(map(str, captured_ports)) if captured_ports else "No active ports"

                if network == 3: # Normal Network Activity -> Green
                    network_ports_card.bgcolor = "#27ae60"
                    network_ports_title.value = "✓ Perfectly Normal Network Activity"
                    network_ports_title.color = "white"
                    network_ports_info.value = f"Wireshark Captured Ports ({len(captured_ports)} active):\n" + (", ".join(map(str, captured_ports)) if captured_ports else "No active TCP/UDP ports captured during window")
                    network_ports_info.color = "white"
                    network_ports_card.visible = True

                    Newtwork_heading.height = 0
                    popup_continer_3.height = 90
                    pop_message.value = f"Perfectly Normal Network Activity, Happy Networking!\nCaptured Wireshark Ports: {ports_str}"
                    popup_continer_3.bgcolor = "green24"
                    popup_continer_3.padding = 10
                    page.update()
                    time.sleep(15)

                elif network == 2: # Caution / Suspected PortScan -> Yellow / Orange
                    network_ports_card.bgcolor = "#f39c12"
                    network_ports_title.value = "⚠ Caution: Suspected Small-Scale PortScan Activity"
                    network_ports_title.color = "#1e272e"
                    network_ports_info.value = f"Wireshark Captured Ports ({len(captured_ports)} active):\n" + (", ".join(map(str, captured_ports)) if captured_ports else "No active TCP/UDP ports captured during window")
                    network_ports_info.color = "#1e272e"
                    network_ports_card.visible = True

                    Newtwork_heading.height = 0
                    popup_continer_3.height = 90
                    pop_message.value = f"Mostly normal network activity, however our AI/ML model suspects a small scale PortScan activity.\nCaptured Wireshark Ports: {ports_str}"
                    popup_continer_3.padding = 10
                    pop_message.color = "#333333"
                    popup_continer_3.bgcolor = "orange12"
                    page.update()
                    time.sleep(15)

                elif network == 1: # Warning / PortScan Attempted -> Red
                    network_ports_card.bgcolor = "#c0392b"
                    network_ports_title.value = "🚨 Warning: PortScan Attempt Detected On System!"
                    network_ports_title.color = "white"
                    network_ports_info.value = f"Wireshark Captured Ports ({len(captured_ports)} active):\n" + (", ".join(map(str, captured_ports)) if captured_ports else "No active TCP/UDP ports captured during window")
                    network_ports_info.color = "white"
                    network_ports_card.visible = True

                    Newtwork_heading.height = 0
                    popup_continer_3.height = 90
                    pop_message.value = f"A PortScan has been attempted on your System!\nCaptured Wireshark Ports: {ports_str}"
                    popup_continer_3.bgcolor = "red24"
                    popup_continer_3.padding = 10
                    page.update()
                    time.sleep(15)

                elif network == -1:
                    network_ports_card.bgcolor = "#c0392b"
                    network_ports_title.value = "❌ Network Analysis Error"
                    network_ports_title.color = "white"
                    network_ports_info.value = "TShark/Wireshark is not installed or not found on PATH."
                    network_ports_card.visible = True

                    Newtwork_heading.height = 0
                    popup_continer_3.height = 60
                    pop_message.value = "TShark/Wireshark is not installed or not found on PATH."
                    popup_continer_3.bgcolor = "red24"
                    popup_continer_3.padding = 10
                    page.update()
                    time.sleep(10)

                elif network == -2:
                    network_ports_card.bgcolor = "#c0392b"
                    network_ports_title.value = "❌ Network Analysis Error"
                    network_ports_title.color = "white"
                    network_ports_info.value = "Network capture failed. Please check administrator permissions or network interface."
                    network_ports_card.visible = True

                    Newtwork_heading.height = 0
                    popup_continer_3.height = 60
                    pop_message.value = "Network capture failed. Please check administrator permissions or network interface."
                    popup_continer_3.bgcolor = "red24"
                    popup_continer_3.padding = 10
                    page.update()
                    time.sleep(10)

                elif network == -3:
                    network_ports_card.bgcolor = "#f39c12"
                    network_ports_title.value = "⚠ No Traffic Captured"
                    network_ports_title.color = "#1e272e"
                    network_ports_info.value = "No network traffic captured during the specified duration."
                    network_ports_card.visible = True

                    Newtwork_heading.height = 0
                    popup_continer_3.height = 60
                    pop_message.value = "No network traffic captured during the specified duration."
                    popup_continer_3.padding = 10
                    pop_message.color = "#333333"
                    popup_continer_3.bgcolor = "orange12"
                    page.update()
                    time.sleep(10)

                Newtwork_heading.height = 60
                popup_continer_3.height = 0
                popup_continer_3.padding = 0
                page.update()
                pop_message.color = "white"
                num = True

            threading.Thread(target=run_network_task).start()
        else:
            def wait_for_wifi():
                nonlocal wifi_status
                while wifi_status != "connected":
                    wifi_status = wifi_detect.check_and_print_wifi_status()
                    popup_continer_3.content = ft.Text("Network Not Connected")
                    popup_continer_3.height = 60
                    Newtwork_heading.height = 0
                    popup_continer_3.bgcolor = "red24"
                    page.update()
                    time.sleep(1)

                popup_continer_3.content = ft.Text("Network Connected")
                popup_continer_3.height = 60
                Newtwork_heading.height = 0
                popup_continer_3.bgcolor = "green24"
                page.update()
                time.sleep(3)
                popup_continer_3.height = 0
                Newtwork_heading.height = 60
                page.update()

            threading.Thread(target=wait_for_wifi).start()
        page.update()
        
############    network_pridict=
      
    
    def network_button_enable(e):
        if(time_1.value!=""):
            try:
                time_1.error_text=None
                time_1.helper_text=None
                page.update()
                time_1.value=int(time_1.value)
                if time_1.value=="":
                        network_analysis.disabled=True
                        network_analysis.bgcolor="#dddddd"
                        network_analysis.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
                        network_analysis.alignment=ft.alignment.center
                        network_analysis.border_radius=20
                        network_analysis.margin=ft.margin.only(left=120,right=120)
                        page.update()
                else:
                    if time_1.value>=600:
                        time_1.helper_text="Analysing may take time"
                        time_1.margin=ft.padding.only(top=5)
                    network_analysis.disabled=False
                    network_analysis.bgcolor="green24"

                    current_dir = os.path.dirname(os.path.abspath(__file__))
                    search_png = os.path.join(current_dir, "images_proj\\search.png")  
                    
                    network_upload_img=ft.Container(ft.Image(src=search_png,width=30,height=40,fit=ft.ImageFit.CONTAIN),width=30,height=40,margin=ft.margin.only(left=42))
                    network_analysis.content=ft.Row(controls=[network_upload_img,ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")])
                    page.update()
            except:
                if(time_1.value!=""):
                    time_1.error_text="Invalid Input"
                    network_analysis.disabled=True
                    network_analysis.bgcolor="#dddddd"
                    network_analysis.bgcolor="#dddddd"
                    network_analysis.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
                    network_analysis.alignment=ft.alignment.center
                    network_analysis.border_radius=20
                    network_analysis.margin=ft.margin.only(left=120,right=120)
                    page.update()
        else:
            time_1.error_text=None
            time_1.helper_text=None
            network_analysis.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
            network_analysis.bgcolor="#dddddd"
            network_analysis.alignment=ft.alignment.center
            network_analysis.border_radius=20
            network_analysis.margin=ft.margin.only(left=120,right=120)
            network_analysis.disabled=True
            network_analysis.bgcolor="#dddddd"
            page.update()
        global Analysing_condition
        Analysing_condition=True
        
    time_1=ft.TextField(label="Enter Number of Secounds",hint_text="Enter Secounds",width=350,height=70,border=False,on_change=network_button_enable,on_submit=network_check)
    time_input=ft.Container(time_1,width=350,height=60,alignment=ft.alignment.center,margin=ft.margin.only(left=120,right=120))
    network_analysis=ft.Container(content=ft.Text("Start Analysis",text_align="left",color="black"),height=50,width=350,disabled=True,alignment=ft.alignment.center,on_click=network_check,border_radius=20,bgcolor="#dddddd",margin=ft.margin.only(left=120,right=120),animate=ft.Animation(600,"bounceOut"))
    
    network_ports_title = ft.Text("Network Analysis Status", weight=ft.FontWeight.W_700, color="white", size=14)
    network_ports_info = ft.Text("Wireshark Captured Ports will be listed here after analysis.", color="white", size=13, selectable=True)
    network_ports_card = ft.Container(content=ft.Column(controls=[network_ports_title, network_ports_info], spacing=6), width=460, bgcolor="#27ae60", border_radius=12, padding=14, margin=ft.margin.only(top=15, bottom=20), visible=False)

    network_heading_png=os.path.join(current_dir, "images_proj\\network_heading.png") 
    Network_image_M=url_image2=ft.Container(ft.Image(src=network_heading_png,width=300,height=250,fit=ft.ImageFit.CONTAIN),alignment=ft.alignment.center,width=300,height=250,margin=ft.margin.only(left=100,top=5,bottom=10))
    network_container=ft.Container(ft.Column(controls=[Network_image_M,ft.Container(ft.Column(controls=[time_input,network_analysis,network_ports_card],spacing=12,width=500,alignment=ft.MainAxisAlignment.CENTER,horizontal_alignment=ft.CrossAxisAlignment.CENTER),width=500,margin=ft.margin.only(bottom=50),alignment=ft.alignment.center)],alignment=ft.MainAxisAlignment.CENTER,horizontal_alignment=ft.CrossAxisAlignment.CENTER,scroll=ft.ScrollMode.AUTO),width=1980,height=1250,expand=True,alignment=ft.alignment.center,bgcolor="#4A6572")
    
    popup_continer_3=ft.Container(content=pop_message,width=600,height=0,animate=ft.Animation(600,"bounceOut"),alignment=ft.alignment.center,blur=5,bgcolor="green",padding=12)    
    
    network_2_png=os.path.join(current_dir, "images_proj\\network_2.png")  
    Newtwork_heading_text=ft.Container(ft.Image(src=network_2_png,width=120,height=130,fit=ft.ImageFit.CONTAIN),width=130,height=130,margin=ft.margin.only(left=40))
    Newtwork_heading=ft.Container(ft.Row(controls=[Newtwork_heading_text,ft.Text("NetInspect",text_align="center",size=35,weight=ft.FontWeight.W_500)]),alignment=ft.alignment.center_left,width=1980,height=60,bgcolor="#405762")
    
    
    Network=ft.Container(
        ft.Column(controls=[popup_continer_3,
                            Newtwork_heading,
                            network_container 
            ]),
        expand=True,
        padding=ft.padding.only(top=30,bottom=30),
        width=500,
        height=600,
        alignment=ft.alignment.center,
    )
    
    def url_detect(e):
        url_button.disabled=True
        url=1
        if(url==1):
            Url_main_imange.height=0
            popup_continer_4.height=60
            pop_message.value="Your feedback has been successfully received. Thanks for helping us improve. We appreciate your valuable input"
            popup_continer_4.bgcolor="green24"
            popup_continer_4.padding=10
            page.update()
            url_button.bgcolor="#dddddd"
            url_button.disabled=True
            page.update()
            from other_python_files import feedback as feedback
            feedback.email_feedback(input.value,"somanathnayak1304@gmail.com")
            
        time.sleep(30)
        Url_main_imange.height=60
        popup_continer_4.height=0
        popup_continer_4.padding=0
        page.update()
    
    # def Analysing2():
    #     global Analysing_condition
    #     a="Analyzing"
    #     b=" Analyzing."
    #     c="  Analyzing.."
    #     d="   Analyzing..."
    #     e="    Analyzing...."
    #     al=[a,b,c,d,e]
    #     i=0
    #     url_button.bgcolor="#dddddd"
    #     page.update()
    #     while(Analysing_condition):
    #         url_button.content=ft.Text(al[i%5],color="black")
    #         time.sleep(0.4)
    #         page.update()
    #         i+=1
    #     print("loop exited")
    #     url_button.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
    #     url_button.bgcolor="#dddddd"
    #     url_button.border_radius=20
    #     page.update()
    #     time_1.value=""
    #     url_button.margin=ft.margin.only(left=120,right=120)
    #     url_button.disabled=True
    #     url_button.padding=0
    #     page.update()    
    #     return
    
    
    def feedback_change(e):
        if(input.value!=""):
            url_button.bgcolor="green24"
            url_button.disabled=False
            page.update()

        else:
            url_button.bgcolor="#dddddd"
            url_button.disabled=True
            page.update()
    #         else:
    #             a="http://"+input.value
    #             m=input.value
    #             con=m.count(".")
    #             if(con>=1):
    #                 validation = validators.url(str(a))
    #                 if validation:
    #                     url_button.disabled=False
    #                     url_button.bgcolor="green24"
    #                     url_img=ft.Container(ft.Image(src=dir+"search.png",width=30,height=40,fit=ft.ImageFit.CONTAIN),width=30,height=40,margin=ft.margin.only(left=42))
    #                     url_button.content=ft.Row(controls=[url_img,ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")])
    #                     page.update()
    #                 else:
    #                     input.error_text="Invalid URL"
    #                     url_button.disabled=True
    #                     url_button.bgcolor="#dddddd"
    #                     url_button.bgcolor="#dddddd"
    #                     url_button.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
    #                     url_button.alignment=ft.alignment.center
    #                     url_button.border_radius=20
    #                     url_button.margin=ft.margin.only(left=120,right=120)
    #                     time.sleep(0.5)
    #                     page.update()
    #             page.update()
    #     else:
    #         input.error_text=None
    #         url_button.disabled=True
    #         url_button.content=ft.Text("Start Analysis",text_align=ft.alignment.center,color="black")
    #         url_button.bgcolor="#dddddd"
    #         url_button.alignment=ft.alignment.center
    #         url_button.border_radius=20
    #         url_button.margin=ft.margin.only(left=120,right=120)
    #         url_button.bgcolor="#dddddd"
    #         page.update()
        
    input=ft.TextField(label="Enter your FeedBack Here",width=350,expand=True,border=False,on_change=feedback_change,multiline=True,min_lines=1,
    max_lines=3,)     
    url_input=ft.Container(input,width=350,height=80,alignment=ft.alignment.center,margin=ft.margin.only(left=80,right=80),)
    url_button=ft.Container(content=ft.Text("Submit",text_align=ft.alignment.center,color="black"),on_click=url_detect,height=40,width=350,disabled=True,bgcolor="#dddddd",alignment=ft.alignment.center,border_radius=20,margin=ft.margin.only(left=120,right=120))
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    feedback_png = os.path.join(current_dir, "images_proj\\feedback.png")
    
    url_image=ft.Container(ft.Image(src=feedback_png,width=80,height=100,fit=ft.ImageFit.CONTAIN),width=60,height=100,margin=ft.margin.only(left=100))
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    url2_png = os.path.join(current_dir, "images_proj\\url2.png")  

    url_image2=ft.Container(ft.Image(src=url2_png,width=300,height=250,fit=ft.ImageFit.CONTAIN),alignment=ft.alignment.center,width=300,height=250,margin=ft.margin.only(left=120,top=20))

    URL_container=ft.Container(ft.Column(controls=[url_image2,ft.Container(ft.Column(controls=[url_input,url_button],spacing=10,width=550,height=150,),width=550,height=150,margin=ft.margin.only(bottom=100))],alignment=ft.MainAxisAlignment.SPACE_BETWEEN,width=600,height=1200,scroll=ft.ScrollMode.AUTO),width=1980,height=1250,expand=True,alignment=ft.alignment.center,bgcolor="#4A6572")
    
    popup_continer_4=ft.Container(content=pop_message,width=600,height=0,animate=ft.Animation(600,"bounceOut"),alignment=ft.alignment.center,blur=5,bgcolor="green",padding=12)    
    
    Url_main_imange=ft.Container(ft.Row(controls=[url_image,ft.Text("FeedBack",text_align="center",size=35,weight=ft.FontWeight.W_500)]),alignment=ft.alignment.center_left,width=1980,height=60,bgcolor="#405762")
    URL=ft.Container(
        ft.Column(controls=[popup_continer_4,
                            Url_main_imange,
                            URL_container
            ]),
        expand=True,
        padding=ft.padding.only(top=30,bottom=30),
        width=500,
        height=600,
        alignment=ft.alignment.center,
    )
  
############################################## Title bar ########################################################################
   
    page.appbar=ft.AppBar(
    center_title=False,
    toolbar_height=60,
    bgcolor="white",
    title=ft.Text("NetX",color="red"),  
    )
############################################## Change Navigation ###############################################################    
    
    def change_nav(e):
        if e.control.selected_index==0:
            page.clean()
            page.add(
                scan
            )
        elif e.control.selected_index==1:
            page.clean()
            page.add(
                file_picker_content
            )
            
        elif e.control.selected_index==2:
            page.clean()
            page.add(
                Network
            )
        elif e.control.selected_index==3:
            page.clean()
            page.add(
                URL
            )
########################################### page navigation #############################################################    
    page.navigation_bar=ft.NavigationBar(
        destinations=[
            ft.NavigationBarDestination(
                icon=ft.Icons.SHIELD_OUTLINED,
                selected_icon=ft.Icons.SHIELD,
                label="Scan",
                ),
            ft.NavigationBarDestination(
                icon=ft.Icons.SCREEN_SEARCH_DESKTOP_OUTLINED,
                selected_icon=ft.Icons.SCREEN_SEARCH_DESKTOP_ROUNDED,
                label="Scan from computer",
            ),
            ft.NavigationBarDestination(
                icon=ft.Icons.MONITOR_HEART_OUTLINED,
                selected_icon=ft.Icons.MONITOR_HEART_ROUNDED,
                label="Activity",   
            ),
            ft.NavigationBarDestination(
                icon=ft.Icons.FEEDBACK_OUTLINED,
                selected_icon=ft.Icons.FEEDBACK_ROUNDED,
                label="FeedBack",   
            ) 
        ],
        
        on_change=lambda e: change_nav(e),  
        
    ) 
    
########################################### page #######################################################################ˀ
    page.add(
        scan
    )
    page.bgcolor="#344955"
    page.update()
if __name__ == "__main__":
    if "--web" in sys.argv or os.environ.get("FLET_VIEW") == "web":
        ft.app(target=main, view=ft.AppView.WEB_BROWSER)
    else:
        ft.app(target=main)
