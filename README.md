# Log-Analysis-Methodology
# 🛡️ 침해사고 대응 로그 분석 

# 📑 목차

## Part 1: 분석가의 마인드셋과 기초 이론
- [1.1 침해사고 분석의 본질](#11-침해사고-분석의-본질)
- [1.2 분석 프레임워크: 5W1H](#12-분석-프레임워크-5w1h)
- [1.3 로그의 종류와 우선순위](#13-로그의-종류와-우선순위)
- [1.4 오탐(False Positive) 제거의 기술](#14-오탐false-positive-제거의-기술) **(New)**

## Part 2: 운영체제별 로그 분석
- [2.1 Linux 시스템 로그 분석](#21-linux-시스템-로그-분석)
- [2.2 Windows 이벤트 로그 분석](#22-windows-이벤트-로그-분석)
- [2.3 웹 서버 로그 분석 (Apache/Nginx/IIS)](#23-웹-서버-로그-분석)

## Part 3: 최신 인프라 로그 분석 **(New)**
- [3.1 Cloud 로그 분석 (AWS)](#31-cloud-로그-분석-aws)
- [3.2 Container/Kubernetes 로그 분석](#32-containerkubernetes-로그-분석)
- [3.3 JSON 로그 분석 (jq 활용)](#33-json-로그-분석-jq-활용)

## Part 4: 침해사고 유형별 분석 전략
- [4.1 웹쉘(Webshell) 공격](#41-웹쉘webshell-공격)
- [4.2 SQL Injection](#42-sql-injection)
- [4.3 DDoS/DoS 공격](#43-ddosdos-공격)
- [4.4 APT/지능형 지속 위협](#44-apt지능형-지속-위협)
- [4.5 랜섬웨어 감염](#45-랜섬웨어-감염)
- [4.6 내부자 위협 (Insider Threat)](#46-내부자-위협-insider-threat)

## Part 5: 실전 명령어 레퍼런스
- [5.1 Linux 분석 명령어](#51-linux-분석-명령어)
- [5.2 Windows 분석 명령어](#52-windows-분석-명령어)
- [5.3 네트워크 분석 명령어](#53-네트워크-분석-명령어)

## Part 6: 보고서 작성과 IoC 추출
- [6.1 타임라인 구성](#61-타임라인-구성)
- [6.2 IoC(Indicator of Compromise) 추출](#62-iocindicator-of-compromise-추출)
- [6.3 보고서 템플릿](#63-보고서-템플릿)

---

# Part 1: 분석가의 마인드셋과 기초 이론

## 1.1 침해사고 분석의 본질

### 🎯 분석의 목적

침해사고 분석은 단순히 "해킹당했다"를 확인하는 것이 아닙니다.

| 질문 | 분석 결과물 |
|------|------------|
| **무슨 일이 일어났는가?** | 공격 기법, 침투 경로 |
| **언제 일어났는가?** | 타임라인 (최초 침투 ~ 탐지) |
| **피해 범위는?** | 영향받은 시스템, 유출 데이터 |
| **어떻게 막을 것인가?** | 재발 방지 대책 |
| **법적 증거는?** | 포렌식 증거, 로그 원본 |

### 🧠 분석가의 3단계 사고 루프

```
┌──────────────────────────────────────────────────────┐
│  1. 가설 수립 (Hypothesis)                           │
│     "공격자가 SQL Injection으로 DB를 탈취했다면..."   │
└───────────────────────┬──────────────────────────────┘
                        ▼
┌──────────────────────────────────────────────────────┐
│  2. 데이터 검증 (Verification)                       │
│     로그에서 증거를 찾아 가설을 증명/반증             │
└───────────────────────┬──────────────────────────────┘
                        ▼
┌──────────────────────────────────────────────────────┐
│  3. 피벗 (Pivot)                                     │
│     발견된 IP, 시간대, User-Agent로 새로운 가설 수립  │
└──────────────────────────────────────────────────────┘
```

## 1.2 분석 프레임워크: 5W1H

모든 침해사고 분석은 다음 6가지 질문에 답하는 과정입니다.

| 항목 | 질문 | 로그에서 찾을 것 |
|------|------|-----------------|
| **Who** | 누가? | Source IP, User-Agent, Username |
| **What** | 무엇을? | 공격 유형, 요청 내용, 실행된 명령 |
| **When** | 언제? | 타임스탬프, 시간대 패턴 |
| **Where** | 어디서? | 대상 서버, URL, 파일 경로 |
| **Why** | 왜? | 공격 동기 (금전, 정보 탈취, 파괴) |
| **How** | 어떻게? | 공격 기법, 도구, 취약점 |

## 1.3 로그의 종류와 우선순위

### 📊 로그 우선순위 매트릭스

| 우선순위 | 로그 유형 | 확인 가능한 정보 | 주요 사고 유형 |
|:--------:|----------|-----------------|---------------|
| ⭐⭐⭐⭐⭐ | 웹 접근 로그 | HTTP 요청, IP, URL, UA | 웹쉘, SQLi, XSS |
| ⭐⭐⭐⭐⭐ | 인증 로그 | 로그인 성공/실패, sudo | 브루트포스, 권한상승 |
| ⭐⭐⭐⭐ | 방화벽/IDS | 네트워크 연결, 탐지 이벤트 | DDoS, 스캔, 측면이동 |
| ⭐⭐⭐⭐ | DB 쿼리 로그 | 실행된 SQL 문 | SQLi, 데이터 유출 |
| ⭐⭐⭐ | 시스템 로그 | 프로세스, 파일 변경 | 악성코드, 백도어 |
| ⭐⭐⭐ | 메일 로그 | 발신/수신 메일 | 피싱, 스팸, 정보유출 |
| ⭐⭐ | DNS 로그 | 도메인 쿼리 | C2 통신, 터널링 |
| ⭐⭐ | DHCP 로그 | IP 할당 이력 | IP 추적 |

## 1.4 오탐(False Positive) 제거의 기술

실제 분석 현장에서 가장 중요한 스킬은 **"진짜 공격(True Positive)과 가짜 경보(False Positive)를 구분하는 능력"**입니다.

### ⚠️ 흔한 오탐 사례와 검증법

| 탐지 패턴 | 오탐 가능성 (FP) | 검증 방법 |
|----------|-----------------|----------|
| **SQL Injection** (`UNION SELECT`) | 개발자가 테스트용으로 입력함<br>보안 스캐너(Acunetix, Nessus) | User-Agent 확인 (`Mozillla` vs `Acunetix`)<br>Source IP가 내부망인지 확인 |
| **Webshell** (`eval`, `cmd`) | 관리자용 정상 도구 (phpMyAdmin)<br>CMS 플러그인 기능 | 파일 경로 확인 (`/phpmyadmin/` vs `/uploads/`)<br>접속자 IP가 관리자인지 확인 |
| **Bruteforce** (로그인 실패 다수) | 패스워드 변경 후 자동 재접속 시도<br>API 연동 오류 | 실패 간격 확인 (기계적 vs 불규칙)<br>계정 잠김 여부 확인 |
| **Port Scan** | 모니터링 시스템의 Health Check | Source IP가 NMS(Network Monitoring System)인지 확인 |

> **💡 Pro Tip**: "맥락(Context)"을 봐야 합니다.
> - `cmd.exe` 실행이 탐지됨 → 누가? (관리자 vs 서비스 계정)
> - `/etc/passwd` 읽기 시도 → 응답 코드는? (200 vs 404)

---

# Part 2: 운영체제별 로그 분석

## 2.1 Linux 시스템 로그 분석

### 📂 주요 로그 파일 위치

| 로그 파일 | 내용 | 분석 포인트 |
|----------|------|------------|
| `/var/log/auth.log` (Debian) | 인증 이벤트 | SSH 로그인, sudo, su |
| `/var/log/secure` (RHEL) | 인증 이벤트 | SSH 로그인, sudo, su |
| `/var/log/syslog` | 시스템 이벤트 | 서비스 시작/중지, 오류 |
| `/var/log/cron` | Cron 작업 | 예약 작업 실행 기록 |
| `~/.bash_history` | 명령어 이력 | 사용자별 실행 명령 |

### 🔍 SSH 브루트포스 탐지

```bash
# 로그인 실패 횟수 by IP
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -20

# 로그인 성공 확인
grep "Accepted" /var/log/auth.log | awk '{print $1,$2,$3,$9,$11}'

# 존재하지 않는 사용자로 시도
grep "Invalid user" /var/log/auth.log
```

### 🔍 권한 상승 (Privilege Escalation) 탐지

```bash
# sudo 사용 이력
grep "sudo:" /var/log/auth.log | grep -v "pam_unix"

# su 명령 사용
grep "su\[" /var/log/auth.log
```

## 2.2 Windows 이벤트 로그 분석

### 📂 주요 이벤트 로그

| 로그 이름 | 위치 | 내용 |
|----------|------|------|
| Security | `Security.evtx` | 로그인, 권한 변경, 감사 이벤트 |
| System | `System.evtx` | 서비스, 드라이버, 시스템 이벤트 |
| PowerShell | `PowerShell.evtx` | PowerShell 실행 기록 |
| Sysmon | `Sysmon.evtx` | 프로세스, 네트워크, 파일 변경 |

### 🔍 핵심 이벤트 ID (Security Log)

| Event ID | 의미 | 분석 포인트 |
|:--------:|------|------------|
| **4624** | 로그인 성공 | Logon Type 확인 (3=네트워크, 10=RDP) |
| **4625** | 로그인 실패 | 브루트포스 탐지 |
| **4648** | 명시적 자격 증명 사용 | 측면 이동 (Lateral Movement) |
| **4688** | 프로세스 생성 | 악성코드 실행 추적 |
| **4698** | 예약 작업 생성 | 지속성 (Persistence) |
| **4720** | 사용자 계정 생성 | 백도어 계정 생성 |

### 🔍 PowerShell 이벤트 분석

```powershell
# PowerShell 스크립트 블록 로깅 (Event ID 4104)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';ID=4104} | 
    Select-Object TimeCreated, Message | Format-List
```

## 2.3 웹 서버 로그 분석

### 📂 Apache/Nginx 로그

**Combined Log Format:**
```
IP - - [Time] "Method URL Protocol" Status Bytes "Referer" "User-Agent"
```

```bash
# 상위 접속 IP (Nginx)
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -10
```

---

# Part 3: 최신 인프라 로그 분석

## 3.1 Cloud 로그 분석 (AWS)

### ☁️ CloudTrail 핵심 이벤트

| Event Name | 의미 | 분석 포인트 |
|------------|------|------------|
| `ConsoleLogin` | 콘솔 로그인 | 비정상 IP/지역, MFA 미사용 |
| `AuthorizeSecurityGroupIngress` | 보안그룹 변경 | `0.0.0.0/0` 오픈 여부 |
| `RunInstances` | 인스턴스 생성 | 채굴용 고사양 인스턴스 생성 |
| `CreateAccessKey` | 키 생성 | 백도어용 키 생성 |
| `GetCallerIdentity` | 신원 확인 | 공격자가 권한 확인 시 주로 사용 |

### 🔍 AWS CLI 로그 분석 예시

```bash
# CloudTrail 로그에서 실패한 로그인 시도 검색 (jq 필요)
cat cloudtrail_log.json | jq '.Records[] | select(.eventName=="ConsoleLogin" and .responseElements.ConsoleLogin=="Failure") | {IP:.sourceIPAddress, User:.userIdentity.userName}'
```

## 3.2 Container/Kubernetes 로그 분석

### 🐳 Kubernetes 핵심 로그

| 로그 소스 | 내용 | 분석 포인트 |
|----------|------|------------|
| **Audit Logs** | API 서버 호출 기록 | `kubectl exec`, `secrets` 접근 |
| **Pod Logs** | 애플리케이션 로그 | 웹쉘, 애플리케이션 오류 |
| **Node System Logs** | 호스트 OS 로그 | Docker 데몬 조작, 권한 상승 |

### 🔍 의심스러운 컨테이너 활동

```bash
# Privileged 컨테이너 실행 탐지 (Audit Log)
grep "privileged" audit.log | grep "true"

# Pod 내 쉘 실행 (exec) 탐지
grep "pods/exec" audit.log | grep "create"
```

## 3.3 JSON 로그 분석 (jq 활용)

현대적인 로그(AWS, ELK, Docker)는 대부분 JSON 형식입니다. `jq`는 필수 도구입니다.

```bash
# JSON 로그에서 IP와 URL만 추출
cat app.log | jq -r '.client_ip + " " + .request.url'

# 응답 코드가 200인 로그만 필터링
cat app.log | jq 'select(.status == 200)'

# 사용자 에이전트별 카운트
cat app.log | jq -r '.user_agent' | sort | uniq -c | sort -rn
```

---

# Part 4: 침해사고 유형별 분석 전략

## 4.1 웹쉘(Webshell) 공격

### 🎯 공격 시나리오
`취약점 스캔 → 업로드 취약점 발견 → 웹쉘 업로드 → 웹쉘 접속 → 명령 실행`

### 🔍 탐지 전략

#### 1단계: 업로드 시도 탐지
```bash
grep -i "POST" access.log | grep -iE "(upload|file|write|image)"
```

#### 2단계: 신규 생성 파일 확인
```bash
find /var/www -name "*.php" -mtime -7 -ls
```

#### 3단계: 웹쉘 접속 패턴 (*Referer 없음*)
```bash
awk '$11 == "\"-\"" && $7 ~ /\.php/ {print $0}' access.log
```

## 4.2 SQL Injection

### 🔍 탐지 패턴
```bash
# UNION SELECT 패턴
grep -iE "union.*(select|all)" access.log

# URL 디코딩 후 분석
grep "%" access.log | awk '{print $7}' | python3 -c "import sys, urllib.parse; print(urllib.parse.unquote(sys.stdin.read()))" | grep -iE "(union|select)"
```

## 4.3 DDoS/DoS 공격

### 🔍 L7 HTTP Flood 탐지
```bash
# 분당 요청 수 집계 (동시간대 폭주 확인)
awk '{print substr($4,2,17)}' access.log | uniq -c | sort -rn | head -20
```

## 4.4 APT/지능형 지속 위협

### 🔍 측면 이동 (Lateral Movement)
```bash
# 윈도우: 네트워크 로그인 (Type 3) + 관리자 공유폴더 접근
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624; LogonType=3} | Where-Object {$_.Message -match "IPC\$"}

# 리눅스: SSH 키 인증으로 여러 서버 접속
grep "Accepted publickey" /var/log/auth.log
```

## 4.5 랜섬웨어 감염

### 🔍 대량 파일 변경 탐지
```bash
# 최근 1시간 내 수정된 파일 수
find / -type f -mmin -60 2>/dev/null | wc -l
```

## 4.6 내부자 위협 (Insider Threat)

### 🔍 비정상 행위 탐지
```bash
# 업무 외 시간(22시~06시) 접속
awk -F'[: ]' '$5 >= 22 || $5 <= 6 {print $0}' auth.log
```

---

# Part 5: 실전 명령어 레퍼런스

## 5.1 Linux 분석 명령어

### 기본 파이프라인
```bash
# 패턴 검색 + 집계 + 정렬
grep "pattern" file | awk '{print $N}' | sort | uniq -c | sort -rn | head -20
```

### 정규식 패턴 (Regex)
```bash
# IP 주소 추출
grep -oE "[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"

# Base64 문자열 (20자 이상)
grep -oE "[A-Za-z0-9+/=]{20,}"
```

## 5.2 Windows 분석 명령어

```powershell
# 이벤트 로그 필터링
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625}
```

## 5.3 네트워크 분석 명령어

```bash
# tcpdump로 HTTP 트래픽 보기
tcpdump -i eth0 port 80 -A

# tshark로 특정 필드 추출
tshark -r capture.pcap -Y "http.request" -T fields -e ip.src -e http.host
```

---

# Part 6: 보고서 작성과 IoC 추출

## 6.1 타임라인 구성

```
| 시간 (UTC) | 이벤트 | 출처 | 증거 |
|------------|--------|------|------|
| 06:01:00 | 취약점 스캔 시작 | access.log | 404 다수 발생 |
| 06:07:45 | 웹쉘 업로드 성공 | access.log | POST /upload 200 OK |
```

## 6.2 IoC(Indicator of Compromise) 추출

```bash
# 공격자 IP 추출
grep -iE "(attack|shell)" access.log | awk '{print $1}' | sort -u > ioc_ip.txt
```

## 6.3 보고서 템플릿

```markdown
# 침해사고 분석 보고서
- **사고 유형**: 웹쉘 업로드 및 시스템 명령어 실행
- **탐지 일시**: 2024-01-21 09:30 (UTC)
- **피해 범위**: /etc/passwd 유출 확인
- **조치 사항**: 공격자 IP 차단, 악성 파일 삭제
```
