"""Build read-only Setup/QA media inside the lab VM container."""
import hashlib
import os
import secrets
import string
import subprocess
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET

MEDIA = Path("/media/lab")
LAB = Path("/lab")
NS = "urn:schemas-microsoft-com:unattend"
WCM = "http://schemas.microsoft.com/WMIConfig/2002/State"
ET.register_namespace("", NS)
ET.register_namespace("wcm", WCM)


def element(parent, tag, text=None, **attrs):
    child = ET.SubElement(parent, "{%s}%s" % (NS, tag), attrs)
    if text is not None:
        child.text = str(text)
    return child


def component(settings, name):
    return element(settings, "component", name="Microsoft-Windows-"+name,
                   processorArchitecture="amd64", publicKeyToken="31bf3856ad364e35",
                   language="neutral", versionScope="nonSxS")


def entry(parent, tag):
    return element(parent, tag, **{"{%s}action" % WCM: "add"})


def locales(parent):
    for tag in ("InputLocale","SystemLocale","UILanguage","UserLocale"):
        element(parent, tag, "en-US")


def answer(filename, password):
    doc = ET.Element("{%s}unattend" % NS)
    pe = element(doc,"settings", **{"pass": "windowsPE"})
    intl = component(pe, "International-Core-WinPE")
    element(element(intl,"SetupUILanguage"),"UILanguage","en-US")
    locales(intl)
    setup = component(pe, "Setup")
    cfg = element(setup, "DiskConfiguration")
    disk = entry(cfg, "Disk")
    element(disk,"DiskID",0)
    element(disk,"WillWipeDisk","true")
    create = element(disk, "CreatePartitions")
    modify = element(disk, "ModifyPartitions")
    for i, (kind, size) in enumerate([("EFI",300),("MSR",16),("Primary",None)], 1):
        part = entry(create,"CreatePartition")
        element(part,"Order",i)
        element(part,"Type",kind)
        element(part,"Size" if size else "Extend",size or "true")
        if i != 2:
            mod = entry(modify,"ModifyPartition")
            element(mod,"Order",1 if i == 1 else 2)
            element(mod,"PartitionID",i)
            element(mod,"Format","FAT32" if i==1 else "NTFS")
            element(mod,"Label","System" if i==1 else "Windows")
            if i==3:
                element(mod,"Letter","C")
    element(cfg, "WillShowUI","OnError")
    image = element(element(setup,"ImageInstall"),"OSImage")
    meta = entry(element(image,"InstallFrom"),"MetaData")
    element(meta,"Key","/IMAGE/INDEX")
    element(meta,"Value",1)
    target = element(image, "InstallTo")
    element(target,"DiskID",0)
    element(target,"PartitionID",3)
    user = element(setup,"UserData")
    element(user,"AcceptEula","true")
    element(user,"FullName","Rogue QA")
    spec = element(doc,"settings",**{"pass": "specialize"})
    settings = component(spec,"Shell-Setup")
    element(settings,"ComputerName","ROGUE-QA")
    element(settings,"TimeZone","UTC")
    cmds = element(component(spec,"Deployment"),"RunSynchronous")
    cmd = entry(cmds,"RunSynchronousCommand")
    element(cmd,"Order",1)
    element(cmd,"Path",r'cmd.exe /c for %D in (D E F G H I J K L) do if exist %D:\ROGUE-QA.TAG call %D:\bootstrap.cmd')
    oobe = element(doc,"settings",**{"pass": "oobeSystem"})
    locales(component(oobe,"International-Core"))
    shell = component(oobe,"Shell-Setup")
    screens = element(shell,"OOBE")
    for tag in ("HideEULAPage","HideOnlineAccountScreens","HideWirelessSetupInOOBE"):
        element(screens,tag,"true")
    element(screens,"ProtectYourPC",3)
    account = entry(element(element(shell,"UserAccounts"),"LocalAccounts"),"LocalAccount")
    element(account,"Name","RogueLab")
    element(account,"Group","Administrators")
    pw = element(account,"Password")
    element(pw,"Value",password)
    element(pw,"PlainText","true")
    ET.ElementTree(doc).write(filename, encoding="utf-8", xml_declaration=True)


def iso(path, label, entries):
    tmp = path.with_suffix(".building.iso")
    subprocess.run(["xorriso","-as","mkisofs","-quiet","-J","-r","-V",label,
                    "-o",str(tmp),"-graft-points",*(f"{name}={src}" for name,src in entries.items())], check=True)
    tmp.replace(path)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["peer"]:
        iso(Path("/tmp/identity.iso"), "ROGUEPEER",
            {name: Path("/peer",name) for name in ("profile.json","wrong-name.json","foreign-ca.json",
                                                    "ca.crt","foreign-ca.crt","peer.crt","peer.key")})
    elif sys.argv[1:] == ["package"]:
        iso(MEDIA/"package.iso","ROGUEPKG",{"release.zip":MEDIA/"release.zip"})
    elif sys.argv[1:] in (["tools"],["tools-display"]):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            early = ET.Element("{%s}unattend" % NS)
            pe = element(early,"settings",**{"pass":"windowsPE"})
            shell = entry(element(component(pe,"Setup"),"RunSynchronous"),"RunSynchronousCommand")
            element(shell,"Order",1)
            element(shell,"Path",r'cmd.exe /c for %D in (C D E F G H I J K L) do if exist %D:\refresh.cmd call %D:\refresh.cmd')
            ET.ElementTree(early).write(work/"Autounattend.xml",encoding="utf-8",xml_declaration=True)
            (work/"refresh.cmd").write_bytes((LAB/"refresh.cmd").read_text().replace("\n","\r\n").encode("ascii"))
            contents={"Autounattend.xml":work/"Autounattend.xml","refresh.cmd":work/"refresh.cmd","guest.ps1":LAB/"guest.ps1"}
            if sys.argv[1]=="tools-display":
                for ext,digest in {
                    "cat":"f6803e01dedd4168a8fa0e4caa11fa93b4150735c4d32f4a9369c9758e57ae20",
                    "inf":"be012d9ed48645bb966483bf15e70cdf5eb0f84bd3bbeb1f4d4aec2d096d5c0d",
                    "sys":"adb624a34dc1b6519af0601268af7c1e3e8972c16c69467f6e3144e66b67f5e1",
                }.items():
                    name="viogpudo."+ext
                    file=MEDIA/"viogpu"/name
                    if hashlib.sha256(file.read_bytes()).hexdigest()!=digest:
                        raise ValueError(f"Unexpected VirtIO display driver digest: {name}")
                    contents[name]=file
            iso(MEDIA/"tools.iso","ROGUETOOLS",contents)
    elif sys.argv[1:] == ["setup"]:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            pw_file = Path("/disk/console-password")
            if not pw_file.exists():
                with open(pw_file,"x",opener=lambda path, flags: os.open(path,flags,0o600)) as f:
                    f.write("Qa1!"+"".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(32)))
            answer(work/"Autounattend.xml", pw_file.read_text())
            (work/"ROGUE-QA.TAG").touch()
            (work/"bootstrap.cmd").write_bytes(
                b'@echo off\r\nset "R=C:\\ProgramData\\RogueLab"\r\nif not exist "%R%" mkdir "%R%"\r\n'
                b'for %%F in (guest.ps1 snapshot.ps1 canaries.ps1) do copy /y "%~dp0%%F" "%R%\\%%F" >nul || exit /b 1\r\n'
                b'pnputil /add-driver "%~dp0netkvm\\netkvm.inf" /install > "%R%\\nic-install.log" 2>&1\r\n'
                b'schtasks /Create /F /TN RogueLabConsole /SC ONSTART /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\ProgramData\\RogueLab\\guest.ps1"\r\n'
                b'schtasks /Run /TN RogueLabConsole\r\n')
            files = {f.name: f for f in work.iterdir()}
            files.update({"guest.ps1": LAB/"guest.ps1","snapshot.ps1":MEDIA/"snapshot.ps1","canaries.ps1":MEDIA/"canaries.ps1"})
            for name, digest in {
                "netkvm.cat": "b4c5c6c70df75777b1e5a44df8fa67bf0f2a85c016cf93f3113c0b3ab01ebc90",
                "netkvm.inf": "60f7c0ff6815b6edc7a8acf2b46b83c4605ddfbacbcd74b15c9d9653159a3a45",
                "netkvm.sys": "1b6f8892d39efe28c1a6b20dcc92b76f7dede567d9628fa8d6cebb62d33daf4c",
                "netkvmp.exe": "d0188e6abc35693776930a757c377067b3738d049a51ec317dbfe5214f5fef74",
            }.items():
                driver = MEDIA/"netkvm"/name
                if hashlib.sha256(driver.read_bytes()).hexdigest() != digest:
                    raise ValueError(f"Unexpected NetKVM driver digest: {name}")
                files["netkvm/"+name] = driver
            iso(MEDIA/"answer.iso","ROGUESETUP",files)
            special=work/"settings.xml"
            tree=ET.parse(work/"Autounattend.xml")
            for setting in list(tree.getroot()):
                if setting.get("pass")=="windowsPE":
                    tree.getroot().remove(setting)
            tree.write(special,encoding="utf-8",xml_declaration=True)
            early=ET.Element("{%s}unattend" % NS)
            pe=element(early,"settings",**{"pass":"windowsPE"})
            shell=entry(element(component(pe,"Setup"),"RunSynchronous"),"RunSynchronousCommand")
            element(shell,"Order",1)
            element(shell,"Path",r'cmd.exe /c for %D in (C D E F G H I J K L) do if exist %D:\finish.cmd call %D:\finish.cmd')
            ET.ElementTree(early).write(work/"Autounattend.xml",encoding="utf-8",xml_declaration=True)
            files["settings.xml"]=special
            for name in ("finish.cmd","complete.cmd"):
                (work/name).write_bytes((LAB/name).read_text().replace("\n","\r\n").encode("ascii"))
                files[name]=work/name
            iso(MEDIA/"finish.iso","ROGUEBOOT",files)
        iso(MEDIA/"package.iso","ROGUEPKG",{"release.zip":MEDIA/"release.zip"})
    else:
        raise SystemExit("use setup (vm) or peer (issuer)")
