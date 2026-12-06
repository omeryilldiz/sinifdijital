# Sınıf Dijital — Tasarım Sistemi (`DESIGN.md`)

Bu doküman, Sınıf Dijital web arayüzünün tüm sayfaları için tek görsel ve davranış rehberidir. Hedef: yapay ve şablon kokan kalıplardan uzak, **sakin, özgün ve güven veren bir çalışma alanı** oluşturmak.

---

## 1. Marka Kimliği ve Görsel Atmosfer ("Editoryal Akademik")

- **Karakter:** Kaliteli bir ders kitabı ile modern, dikkat dağıtmayan dijital çalışma masasının birleşimi.
- **Ton:** Sakin, net, öğrenciyi ve öğretmeni yormayan, içerik odaklı arayüz.
- **Temel İlke:** Süs değil okunabilirlik önceliklidir. Yüksek kontrastlı metinler, belirgin hiyerarşi ve gereksiz görsel gürültüden arınmış yüzeyler kullanılır.

---

## 2. Renk Sistemi

| Rol | Değişken / Kod | Kullanım Alanı |
| :--- | :--- | :--- |
| **Marka Ana (Lacivert)** | `--primary-color: #00457C` | Ana başlıklar, birincil butonlar, aktif sekmeler, marka vurgusu |
| **Marka Ana Koyu** | `#00345E` | Birincil buton hover/active durumu |
| **Marka Vurgu (Turkuaz)** | `--accent-color: #00A5AD` | İkincil vurgu, odak halkası, okuma ilerleme çubuğu, küçük rozetler |
| **Sayfa Zemini** | `#F8FAFC` | Ana sayfa ve arka plan yüzeyi |
| **Kart / Form Zemini** | `#FFFFFF` | İçerik kartları, form alanları, modallar |
| **Hafif Vurgu Yüzeyi** | `#F1F5F9` | İkincil kutular, tablo başlıkları, hover arka planları |
| **Ana Metin** | `#0F172A` | Başlıklar, güçlü vurgular |
| **Gövde Metni** | `#334155` | Paragraflar, form etiketleri, açıklamalar |
| **İkincil Metin** | `#64748B` | Yardımcı notlar, tarihler, placeholder |
| **İnce Kenarlık** | `#E2E8F0` | Kart ve bölüm ayırıcı kenarlıklar |
| **Form Input Kenarlığı** | `#CBD5E1` | Input, select ve ikincil buton çerçeveleri |
| **Odak Halkası (Focus)** | `rgba(0, 165, 173, 0.22)` | Input ve buton klavye/odak halkası |
| **Başarı (Success)** | Metin `#15803D` / Zemin `#DCFCE7` | Doğru cevap, başarılı işlem |
| **Hata (Danger)** | Metin `#DC2626` / Zemin `#FEF2F2` | Hatalı giriş, yanlış şık |
| **Uyarı (Warning)** | Metin `#B45309` / Zemin `#FEF3C7` | Dikkat ve boş durum uyarıları |

---

## 3. Tipografi

- **Font Ailesi:** `'Montserrat', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif`
- **Ölçek ve Ağırlıklar:**
  - **Sayfa Başlığı:** `28–32px`, `font-weight: 700`, `letter-spacing: -0.02em`, `line-height: 1.25`
  - **Bölüm / Kart Başlığı:** `20–22px`, `font-weight: 700`, `line-height: 1.3`
  - **Alt Başlık / Kart Başlığı:** `15–16px`, `font-weight: 600`, `line-height: 1.4`
  - **Gövde Metni:** `15–16px`, `font-weight: 400`, `line-height: 1.65`
  - **Yardımcı Metin / Etiket:** `13–14px`, `font-weight: 500–600`, `line-height: 1.4`

---

## 4. Boşluk, Köşe Yuvarlaklığı ve Derinlik

- **Boşluk Ritmi (4 / 8px Ölçeği):** `8px`, `12px`, `16px`, `24px`, `32px`, `40px`
- **Köşe Yuvarlaklıkları:**
  - Input, buton, küçük uyarı kutusu: `8–10px`
  - Kart ve auth ana konteyneri: `12–16px`
  - Küçük rozet/etiket (`badge` / `pill`): `999px` (yalnızca küçük etiketlerde)
- **Derinlik Modeli:** Ağır ve bulanık drop-shadow yerine **`1px solid #E2E8F0` net kenarlık** ve çok hafif yüzey gölgesi (`0 4px 20px rgba(15, 23, 42, 0.05)`) tercih edilir.

---

## 5. Bileşen Standartları

### Birincil Buton
- Düz `#00457C` zemin, `#FFFFFF` metin; hover'da `#00345E` (abartılı neon degrade yok).
- Form gönderim butonlarında `<input type="submit">` yerine **`<button type="submit">`** kullanılır; böylece yükleniyor spinner'ı ve metin değişimi güvenle çalışır.

### Google ile Giriş Butonu
- Resmi Google buton kimliği: `#FFFFFF` zemin, `1px solid #CBD5E1` kenarlık, `#1E293B` koyu nötr metin, çok renkli minimal SVG Google "G" logosu.
- Kesinlikle kırmızı `btn-outline-danger` kullanılmaz.

### Form Alanları
- E-posta alanları `type="email"`, şifre alanları `type="password"` olmalıdır.
- Anlamlı placeholder ve şifre alanlarında erişilebilir **göster/gizle göz butonu** bulunur.
- Minimum dokunma yüksekliği **`44px`**, odak durumunda `#00A5AD` kenarlık ve `rgba(0, 165, 173, 0.22)` odak halkası uygulanır.

### Üyelik Sayfaları Düzeni (Giriş / Kayıt / Şifre Sıfırlama)
- **Masaüstü:** Ortalı, en fazla **`880–920px`** genişlikte tek birleşik 2 sütunlu kart (solda kurumsal/editoryal panel, sağda **`420–460px`** temiz form).
- **Mobil (`≤991px`):** Sol panel kompakt bir başlığa sadeleşir veya gizlenir; giriş formu sayfa açıldığında **kaydırmadan doğrudan ilk ekranda** görünür.

---

## 6. Görsel ve İllüstrasyon Kuralları

- **Tercih Edilen Görsel Dil:** Hafif kareli/noktalı defter dokusu (saf CSS/SVG), sade tek renk ince çizgi (line-art) akademik SVG motifler veya gerçek arayüz önizlemeleri.
- **Raster Görseller:** Gerçekten gerektiğinde **WebP** formatında ve **`< 100 KB`** boyutunda optimize edilir.
- Masaüstü sol panel görselleri mobilde gizlenerek veri ve ilk açılış hızı korunur.

---

## 7. Kesinlikle Yapılmayacaklar (Anti-AI-Slop Kuralları)

1. Mor–mavi neon gradientler ve yapay parıltılar kullanma.
2. Abartılı `glassmorphism` (aşırı bulanık cam kartlar) ve ağır gölgeler kullanma.
3. Parlak, plastik görünümlü 3D AI illüstrasyonları ve jenerik stok öğrenci fotoğrafları kullanma.
4. Her başlığın, alt satırın ve kartın yanına gereksiz emoji veya dekoratif ikon yığma.
5. Sayfayı şişiren aşırı boşluklar (dev padding'ler) kullanma.
6. Canlıya giden şablonlarda `console.log(...)` hata ayıklama çıktısı bırakma.
