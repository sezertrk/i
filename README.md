# İETT PC Tarama

Ağ üzerindeki bilgi işlem (PC) istasyonlarını tarayan, açık portları ve servisleri
tespit edip konsol + CSV raporu üreten Python aracı. **Sadece stdlib kullanır, kurulum gerekmez.**

## Kullanım

```bash
python3 iett_tarama.py                                  # varsayılan hedeflerle tara
python3 iett_tarama.py --targets 10.0.0.1-10.0.0.50     # IP aralığı
python3 iett_tarama.py --targets 192.168.1.0/24 --ports 22,80,443,3389
python3 iett_tarama.py --timeout 0.5 --threads 50 -o rapor.csv
```

### Seçenekler
| Seçenek | Açıklama | Varsayılan |
|---|---|---|
| `--targets` | Virgülle ayrılmış IP / CIDR / aralık / hostname | `127.0.0.1` |
| `--ports` | Port listesi veya aralığı (`22,80-100`) | yaygın servis portları |
| `--timeout` | Port başına zaman aşımı (sn) | `1.0` |
| `--threads` | Eşzamanlı host sayısı | `10` |
| `-o` | CSV çıktı dosyası | `iett_tarama_raporu.csv` |

## Özellikler
- TCP connect port tarama (host içi paralel)
- Hostname çözümleme (ters DNS) ve aktif/pasif tespiti
- Servis isimleri eşlemesi (SSH, RDP, SMB, WinRM vb.)
- Türkçe konsol raporu + Excel uyumlu CSV (`;` ayraçlı, UTF-8 BOM)
- Geçersiz girdi kontrolü ve anlamlı hata mesajları

## Testler

```bash
python3 -m unittest test_iett_tarama -v   # 14 birim testi
```

> ⚠️ Yalnızca kendi yönettiğiniz ağlarda kullanın.
