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

## Q1. What is the filename of the artifact responsible for initiating the compromise?
-Kiểm tra file History trong Edge
<img width="1902" height="731" alt="image" src="https://github.com/user-attachments/assets/5297aacd-81f2-43f7-9f96-406355d5c5d0" />

 
-Phát hiện nạn nhân đã truy cập https://github.com/y0r111/atlas và tải xuống thông qua lệnh git clone
<img width="1906" height="796" alt="image" src="https://github.com/user-attachments/assets/8df4ab46-bf60-478e-a77f-dfd3472fa4b7" />

-Kiểm tra thư mục dự án atlas sẽ thấy tệp tin độc hại 
<img width="1917" height="786" alt="image" src="https://github.com/user-attachments/assets/0bd051e6-dda6-4b6e-82a3-09f993778fcc" />



### Đáp án: inter.woff2

##  Q2 What is the complete URL used by inter.woff2 to retrieve the next stage payload?

Như phân tích đoạn mã ở phía trên 
Tập lệnh tải xuống Serv1ce.ps1 vào thư mục Temp thông qua http://172.31.57.172:8000/ và chạy nó thông qua PowerShell. Ba giây sau khi hàm gọi lại của tiến trình PowerShell chạy, tập lệnh cố gắng xóa tệp đã tải xuống.
### Đáp án: http://172.31.57.172:8000/Serv1ce.ps1

## Q3) What is the filename of the primary malicious executable introduced onto the compromised workstation?
Một tệp mã độc có thể xuất hiện ở nhiều vị trí khác nhau trên hệ thống (vị trí tải về ban đầu trong Temp và bản sao duy trì quyền truy cập trong Startup hoặc AppData). Để không nhầm lẫn giữa đường dẫn thực thi đầu tiên và đường dẫn persistence, cần đối chiếu dấu thời gian tạo tệp trong $MFT với trường New Process Name trong Security.evtx (Event ID 4688)
<img width="1917" height="785" alt="image" src="https://github.com/user-attachments/assets/b734a3da-2a0c-4cc9-8151-f5bcb550978e" />

Kiểm tra lại file WindowsUpdate.exe xác nhận đây là malware
<img width="1917" height="915" alt="image" src="https://github.com/user-attachments/assets/2b7a4790-ba97-4c2b-b061-2216975e86b7" />



### Đáp án : WindowsUpdate.exe

## Q4) When was the primary malicious executable first executed (UTC)?
Phân tích WINDOWSUPDATE.EXE-C210D63B.pf (Windows\Prefetch) bằng Pecmd
<img width="1917" height="990" alt="image" src="https://github.com/user-attachments/assets/a53098a3-4002-4cbc-8f5f-1a916e3d439f" />



### Đáp án : 04-12-2026 13:20:17

Như phân tích ở Q4 <img width="1895" height="741" alt="image" src="https://github.com/user-attachments/assets/31277d16-ede7-4181-810d-6aeaee8e4054" />

Điều này cho thấy kỹ thuật duy trì quyền truy cập (Persistence) của mã độc là sao chép WindowsUpdate.exe vào thư mục Startup của user kimsh
<img width="1917" height="800" alt="image" src="https://github.com/user-attachments/assets/3ecbb9da-20e2-48bb-9b51-9b1e05ef4312" />



## Đáp án: 04-12-2026 13:20:17_kimsh
