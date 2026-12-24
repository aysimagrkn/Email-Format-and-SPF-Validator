import re
import os
import json
import sys

SON_IKI_HANE = 63
IP_ESIGI = (SON_IKI_HANE % 3) + 2
ADRES_ESIGI = 2 ** ((SON_IKI_HANE % 5) + 4)


def spf_kapsami(izinli_ipler):
    if len(izinli_ipler) > IP_ESIGI:
        return "genis"
    if toplam_adres_sayisi(izinli_ipler) > ADRES_ESIGI:
        return "genis"
    return "dar"


def eposta_gecerli_mi(adres):
    desen = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
    return re.match(desen, adres) is not None



def from_adresini_bul(metin):
    eslesme = re.search(r"^From:.*<(.+?)>", metin, re.MULTILINE)
    if eslesme is None:
        return ""
    return eslesme.group(1)

def ip_gecerli_mi(ip):
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip) is None:
        return False
    for parca in ip.split("."):
        if int(parca) < 0 or int(parca) > 255:
            return False
    return True



def gonderen_ip_bul(metin):
    eslesme = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", metin)
    if eslesme is None:
        return ""
    return eslesme.group(1)


def izinli_ipleri_bul(spf_metni):
    return re.findall(r"ip4:(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)", spf_metni)


def ip_sayiya_cevir(ip):
    parcalar = ip.split(".")
    return int(parcalar[0]) * 256 ** 3 + int(parcalar[1]) * 256 ** 2 + int(parcalar[2]) * 256 + int(parcalar[3])

def kayit_adres_sayisi(kayit):
    if "/" not in kayit:
        return 1
    onek = int(kayit.split("/")[1])
    if onek > 32:
        return 0
    return 2 ** (32 - onek)

def toplam_adres_sayisi(izinli_ipler):
    toplam = 0
    for kayit in izinli_ipler:
        toplam += kayit_adres_sayisi(kayit)
    return toplam


def kayit_eslesiyor_mu(ip, kayit):
    if "/" not in kayit:
        return ip == kayit
    ag, onek = kayit.split("/")
    onek = int(onek)
    if onek > 32 or not ip_gecerli_mi(ag):
        return False
    blok = 2 ** (32 - onek )
    return ip_sayiya_cevir(ip) // blok == ip_sayiya_cevir(ag) // blok
 
def spf_sonucu(ip, izinli_ipler):
    if not ip_gecerli_mi(ip):
        return "fail"
    for kayit in izinli_ipler:
        if kayit_eslesiyor_mu(ip, kayit):
            return "pass"
    return "fail"

def severity_belirle(adres_gecerli, spf):
    if adres_gecerli and spf == "pass":
        return "Low"
    if not adres_gecerli and spf == "pass":
        return "Medium"
    if adres_gecerli and spf == "fail":
        return "High"
    if not adres_gecerli and spf == "fail":
        return "Critical"


def oneri_belirle(severity, kapsam):
    if severity == "Low":
        oneri = "E-posta güvenli."
    elif severity == "Medium":
        oneri = "E-posta adresi geçersiz ama SPF doğrulaması başarılı."
    elif severity == "High":
        oneri = "E-posta adresi geçerli fakat SPF doğrulaması başarısız."
    else:
        oneri = "E-posta adresi geçersiz ve SPF doğrulaması başarısız."
    if kapsam == "genis":
        oneri += " SPF kaydı geniş bir adres aralığına izin veriyor, aralığı daraltın."
    return oneri


for dosya_adi in ("mail.txt", "spf.txt"):
    if not os.path.exists(dosya_adi):
        print(dosya_adi + " bulunamadı.")
        sys.exit(1)

with open("mail.txt", encoding="utf-8") as dosya:
    metin = dosya.read()

with open("spf.txt", encoding="utf-8") as dosya:
    spf_metni = dosya.read()

adres = from_adresini_bul(metin)
ip = gonderen_ip_bul(metin)
izinli = izinli_ipleri_bul(spf_metni)
sonuc = spf_sonucu(ip, izinli)
adres_gecerli = eposta_gecerli_mi(adres)
severity = severity_belirle(adres_gecerli, sonuc)
kapsam = spf_kapsami(izinli)

rapor = {
    "izinli_kayit_sayisi": len(izinli),
    "izinli_adres_sayisi": toplam_adres_sayisi(izinli),
    "ip_gecerli": ip_gecerli_mi(ip),
    "ip_esigi": IP_ESIGI,
    "spf_kapsami": kapsam,
    "from_adres": adres,
    "adres_esigi": ADRES_ESIGI,
    "adres_gecerli": adres_gecerli,
    "gonderen_ip": ip,
    "spf_sonuc": sonuc,
    "severity": severity,
    "oneri": oneri_belirle(severity, kapsam),
}

with open("rapor.json", "w", encoding="utf-8") as dosya:
    json.dump(rapor, dosya, ensure_ascii=False, indent=3)

print("Rapor yazıldı: rapor.json")
