---
title: "[BiosCTF 2026] Zero Hour"
date: 2026-12-15 10:52:00 +0700
categories: [CTF, DFIR]
tags: [forensic, biosctf2026]
---


***Description:***

***A developer’s workstation has been compromised following routine development activity. Examine the provided evidence to uncover exactly what occurred on the system***

<img width="838" height="948" alt="image" src="https://github.com/user-attachments/assets/770272af-75bf-462e-be9c-f294fb17d0fa" />


Quan sát tổng quan Evidence Tree của ảnh đĩa Zero Hour.E01, ngoài các thư mục mặc định thì kimsh là tài khoản người dùng duy nhất hoạt động trên máy nên sẽ là trọng tâm điều tra ban đầu. Bên cạnh đó, thư mục Windows cùng các  dữ liệu hệ thống tệp ($MFT) sẽ cung cấp nhật ký sự kiện (Security.evtx) và Prefetch để đối chiếu hành vi thực thi trong các bước tiếp theo

## \# Q1. What is the filename of the artifact responsible for initiating the compromise?
> *“Format: Filename.ext”*

- Kiểm tra file History trong Edge
<img width="1902" height="731" alt="image" src="https://github.com/user-attachments/assets/5297aacd-81f2-43f7-9f96-406355d5c5d0" />

 
-Phát hiện nạn nhân đã truy cập https://github.com/y0r111/atlas và tải xuống thông qua lệnh git clone
<img width="1906" height="796" alt="image" src="https://github.com/user-attachments/assets/8df4ab46-bf60-478e-a77f-dfd3472fa4b7" />

-Kiểm tra thư mục dự án atlas sẽ thấy tệp tin độc hại 
<img width="1917" height="786" alt="image" src="https://github.com/user-attachments/assets/0bd051e6-dda6-4b6e-82a3-09f993778fcc" />



### Đáp án: inter.woff2

## \# Q2. What is the complete URL used by inter.woff2 to retrieve the next stage payload?
> *“Format: http://IP:PORT/Filename.ext”*

Như phân tích đoạn mã ở phía trên 
Tập lệnh tải xuống Serv1ce.ps1 vào thư mục Temp thông qua http://172.31.57.172:8000/ và chạy nó thông qua PowerShell. Ba giây sau khi hàm gọi lại của tiến trình PowerShell chạy, tập lệnh cố gắng xóa tệp đã tải xuống.
### Đáp án: http://172.31.57.172:8000/Serv1ce.ps1

## \# Q3. What is the filename of the primary malicious executable introduced onto the compromised workstation?
> *“Format: Filename.ext”*
Phát hiện tệp WindowsUpdate.exe được tạo ngày 12/4/2026 nằm cạnh thư viện mã hóa libcrypto-4-x64.dll. Về bản chất, các tiến trình cập nhật hợp pháp của Windows (wuauclt.exe, UsoClient.exe) luôn nằm trong C:\Windows\System32 hoặc WinSxS và có chữ ký số của Microsoft, không bao giờ tồn tại trong AppData\Local\Temp của người dùng. Đây là tiến trình đang lưu ý 
<img width="1917" height="785" alt="image" src="https://github.com/user-attachments/assets/b734a3da-2a0c-4cc9-8151-f5bcb550978e" />

Kiểm tra lại file WindowsUpdate.exe xác nhận đây là malware
<img width="1917" height="915" alt="image" src="https://github.com/user-attachments/assets/2b7a4790-ba97-4c2b-b061-2216975e86b7" />



### Đáp án : WindowsUpdate.exe

## \# Q4. When was the primary malicious executable first executed (UTC)?
> *“Format: YYYY-MM-DD HH:MM:SS”*

Phân tích WINDOWSUPDATE.EXE-C210D63B.pf (Windows\Prefetch) bằng Pecmd
<img width="1917" height="990" alt="image" src="https://github.com/user-attachments/assets/a53098a3-4002-4cbc-8f5f-1a916e3d439f" />



### Đáp án : 04-12-2026 13:20:17

## \# Q5. When was persistence first established (UTC) and which user account was affected?
> *“Format: YYYY-MM-DD HH:MM:SS_username”*


Như phân tích ở Q4 <img width="1895" height="741" alt="image" src="https://github.com/user-attachments/assets/31277d16-ede7-4181-810d-6aeaee8e4054" />

Điều này cho thấy kỹ thuật duy trì quyền truy cập (Persistence) của mã độc là sao chép WindowsUpdate.exe vào thư mục Startup của user kimsh
<img width="1917" height="800" alt="image" src="https://github.com/user-attachments/assets/3ecbb9da-20e2-48bb-9b51-9b1e05ef4312" />

## Đáp án: 04-12-2026 13:20:17_kimsh

## \# Q6. What is the IP address and port of the primary C2 server?
> *“Format: IP:PORT”*

Mở IDA để phân tích tĩnh WindowsUpdate.exe 
Hàm connect_to_c2 chịu trách nhiệm thiết lập kết nối TCP đến máy chủ Command and Control (C2) thông qua địa chỉ IP 172.31.57.172 và cổng 8080. Đây là thành phần cho phép mã độc liên lạc với máy chủ điều khiển từ xa để phục vụ các hoạt động tiếp theo
<img width="1206" height="481" alt="image" src="https://github.com/user-attachments/assets/dfd0bad0-212a-4b81-ac48-5d3d12602eb1" />

### Đáp án: 172.31.57.172:8080

## \# Q7. What is the encryption key used for C2 communication?
> *“Format: String”*

Nhìn lại vào hàm main . Biến v7  lưu cấu trúc chứa khóa mã hóa (encryption key) được thiết lập bên trong hàm init_crypto (tại địa chỉ 140001694) và sau đó được truyền vào decrypt_data
<img width="1917" height="687" alt="image" src="https://github.com/user-attachments/assets/577fd705-fd47-41d1-b761-ba8f8236c861" />

<img width="1506" height="537" alt="image" src="https://github.com/user-attachments/assets/d3ba1ede-b3a5-453e-bcd9-b7928480c7e2" />
## Đáp án: BytJrBVgxE90Qv40ifSnuO0OjIwU1kCA

## \# Q8. What system commands were executed by the attacker, in chronological order?
> *“Format: command1, command2, command3”*

Lệnh được gửi qua C2 và WindowsUpdate.exe thực thi nên chúng nhiều khả năng là tiến trình con của WindowsUpdate.exe, sau mốc 13:20:17
<img width="1401" height="985" alt="image" src="https://github.com/user-attachments/assets/0c8b8901-b359-4813-a78f-402b04a8ce47" />
Ngoài ra ở tiến trình AUDITPOL.EXE-FE8D42C2.pf đã chạy lúc 12/4/2026 1:18:12 PM (ngay trước khi tấn công) cho biết đây là Event ID 4688 như vậy các tiến trình con đều nằm trong Event 4688
```powershell
Get-WinEvent -Path .\Security.evtx -FilterXPath "*[System[EventID=4688]]" -Oldest |
    Where-Object { $_.Message -match 'cmd_out\.txt' } |
    ForEach-Object {
        "{0:HH:mm:ss}  {1}" -f $_.TimeCreated.ToUniversalTime(), $_.Properties[8].Value
    }
```
<img width="983" height="240" alt="image" src="https://github.com/user-attachments/assets/8d956e96-7133-4131-88ed-765f9de4210f" />

### Đáp án: whoami,ipconfig,dir,netstat

## \# Q9. Provide the absolute path of the file used to store the results of the attacker's system reconnaissance.
> *“Format: C:\Path\To\File.ext”*

Các lệnh: whoami, ipconfig, dir, netstat chuyển hướng đầu ra (stdout và stderr) vào file tạm này trước khi mã độc đọc nội dung, mã hóa AES-256 và gửi về máy chủ C2
<img width="1916" height="716" alt="image" src="https://github.com/user-attachments/assets/91b845d8-6c48-49d4-a8ae-256a8b4de385" />

### Đáp án: C:\Temp\cmd_out.txt

## \# Q10. When was the secondary malicious executable first executed (UTC)?
> *“Format: YYYY-MM-DD HH:MM:SS”*

Trong hàm drop_and_run_infostealer(), nó đã tải xuống tệp WarFault.exe và sao chép nó vào thư mục C:\Users\%s\AppData\Local\Temp\ rồi thực thi tệp đó
<img width="1162" height="608" alt="image" src="https://github.com/user-attachments/assets/46ba9bf0-b23d-48b2-a1ee-57cb88de093b" />
Phân tích tệp \Windows\Prefetch\WARFAULT.EXE-4C9A2E13.pf bằng PECmd 
<img width="1605" height="470" alt="image" src="https://github.com/user-attachments/assets/e7de2783-1ad0-4b9b-b6ee-26c94f1fc31e" />
Đáp án: 04-12-2026 13:20:54

## \# Q11. What is the absolute filesystem path of the executable responsible for unauthorized data collection?
> *“Format: C:\Path\To\Executable.exe”*

Như đã phân tích trong hàm <code><span style="color:red">drop_</span>and_run_infostealer</code> mã độc lấy tên người dùng hiện tại (kimsh qua GetUserNameA) và tải tệp thực thi infostealer WarFault.exe về 
Kiểm tra Event ID 4688 vào khoảng thời gian 13:21:40. iến trình này cũng được ghi nhận chạy từ đúng đường dẫn C:\Users\kimsh\AppData\Local\Temp\WarFault.exe để gom và nén dữ liệu trình duyệt (C:\Temp\browser_data $\rightarrow$ C:\Temp\data.zip)
<img width="823" height="532" alt="image" src="https://github.com/user-attac<img width="1541" height="576" alt="image" src="https://github.com/user-attachments/assets/30d1023c-e8d0-4b64-ae8e-5fad697f6033" />
hments/assets/01d2ad7f-2672-47dc-8e70-e26151507052" />


### Đáp án: C:\Users\kimsh\AppData\Local\Temp\WarFault.exe

## \# Q12. What is the full path of the file prepared for data exfiltration?
> *“Format: C:\Path\To\File.ext”*

Trong Security.evtx(ID 4688) ,lúc 13:21:40, tiến trình WarFault.exe đã thực thi lệnh nén toàn bộ dữ liệu thu thập được từ thư mục C:\Temp\browser_data thành một tệp nén duy nhất để chuẩn bị gửi ra ngoài
<img width="901" height="581" alt="image" src="https://github.com/user-attachments/assets/4e7a1e06-459c-4a59-bd84-d3f0d0f414ec" />

### Đáp án: C:\Temp\data.zip

## \# Q13. What is the destination IP address and port used for data exfiltration?
> *“Format: IP:PORT”*

Ta sẽ phân tích Event ID 5156  ghi lại trực tiếp mọi kết nối mạng đi ra ngoài của tiến trình WarFault.exe

<img width="1541" height="576" alt="image" src="https://github.com/user-attachments/assets/cfc9e5a1-aaf7-4a6a-9fd8-8802ed0ae088" />


### Đáp án : 192.168.1.42:5418


## \# Q14. How many unique malicious executables were executed during the compromise?
> *“Format: Number”*

Trong suốt quá trình tấn công, chỉ có 2 tệp thực thi độc hại duy nhất  được thực thi trên hệ thống
-WindowsUpdate.exe (C:\Users\kimsh\AppData\Local\Temp\WindowsUpdate.exe — sau đó được sao chép vào thư mục Startup để duy trì quyền truy cập): Tệp thực thi giai đoạn đầu (primary backdoor / C2 implant) chịu trách nhiệm kết nối về máy chủ điều khiển 172.31.57.172:8080, thực thi các lệnh trinh sát và tải xuống mã độc thứ cấp

-WarFault.exe (C:\Users\kimsh\AppData\Local\Temp\WarFault.exe): Tệp thực thi độc hại con được WindowsUpdate.exe tải về từ http://172.31.57.172:8000/WarFault.exe, thực hiện thu thập dữ liệu trình duyệt (C:\Temp\browser_data), nén thành C:\Temp\data.zip và gửi ra ngoài qua 192.168.1.42:5418

### Đáp án : 2

## FLAG: <strong><span style="color:red">bi0sctf{1nv3st1gat110n_r3v3al3d_th3_truth_gg5_829471}</span></strong>


---

## \# Tổng kết Điều tra: Attack Chain & DFIR Investigation Flow

### 1. Chuỗi Hành vi Tấn công (End-to-End Attack Chain)

```text
[Initial Access] Git Clone repo độc hại ([github.com/y0r111/atlas](https://github.com/y0r111/atlas) -> inter.woff2)
       │
       ▼
[Execution - Stage 1] inter.woff2 tải & chạy Serv1ce.ps1 (172.31.57.172:8000) qua PowerShell (tự xóa sau 3s)
       │
       ▼
[Execution & Persistence] Thả & chạy WindowsUpdate.exe (13:20:17 UTC) + tự sao chép vào Startup của user kimsh
       │
       ▼
[Command & Control] Kết nối TCP tới C2 172.31.57.172:8080 | Mã hóa AES-256 (Key: BytJrBVgxE90Qv40ifSnuO0OjIwU1kCA)
       │
       ▼
[Discovery] Thực thi whoami, ipconfig, dir, netstat -> xuất tạm ra C:\Temp\cmd_out.txt -> mã hóa gửi về C2
       │
       ▼
[Execution - Stage 2] Tải & kích hoạt Infostealer WarFault.exe (13:20:54 UTC) trong AppData\Local\Temp
       │
       ▼
[Collection & Staging] Gom dữ liệu trình duyệt vào C:\Temp\browser_data -> nén thành C:\Temp\data.zip (13:21:40 UTC)
       │
       ▼
[Exfiltration] Tuồn C:\Temp\data.zip ra máy chủ đích 192.168.1.42:5418 -> dọn dẹp dấu vết trên đĩa





