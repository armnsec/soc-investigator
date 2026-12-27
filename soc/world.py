"""A made-up company and one week of its logs, from Monday 2 to Sunday 8 November 2026.

Everything is generated and the same on every computer. Domains end in .example and public addresses come from the
ranges reserved for documentation, so nothing here belongs to a real person or company.
"""
import random
import sqlite3
from datetime import datetime, timedelta

START = datetime(2026, 11, 2)
TABLES = {
    "users": "username TEXT PRIMARY KEY, name TEXT, department TEXT, title TEXT, home_ip TEXT, home_country TEXT",
    "hosts": "hostname TEXT PRIMARY KEY, ip TEXT, kind TEXT, owner TEXT, purpose TEXT",
    "ip_info": "ip TEXT PRIMARY KEY, country TEXT, note TEXT",
    "tickets": "ticket_id TEXT PRIMARY KEY, opened TEXT, requester TEXT, kind TEXT, text TEXT",
    "auth": "event_id TEXT PRIMARY KEY, time TEXT, username TEXT, target TEXT, source_ip TEXT, country TEXT, method TEXT, result TEXT",
    "process": "event_id TEXT PRIMARY KEY, time TEXT, hostname TEXT, username TEXT, parent TEXT, process TEXT, command_line TEXT, signer TEXT",
    "network": "event_id TEXT PRIMARY KEY, time TEXT, hostname TEXT, process TEXT, dest_ip TEXT, dest_name TEXT, dest_port INTEGER, bytes_out INTEGER, bytes_in INTEGER",
    "email": "event_id TEXT PRIMARY KEY, time TEXT, sender TEXT, recipient TEXT, subject TEXT, attachment TEXT, link TEXT",
    "cloud": "event_id TEXT PRIMARY KEY, time TEXT, identity TEXT, source_ip TEXT, action TEXT, resource TEXT, result TEXT",
    "files": "event_id TEXT PRIMARY KEY, time TEXT, hostname TEXT, username TEXT, action TEXT, path TEXT, file_count INTEGER, bytes INTEGER",
}
PREFIX = {"auth": "AUTH", "process": "PROC", "network": "NET", "email": "MAIL", "cloud": "CLOUD", "files": "FILE", "tickets": "TCK"}
FIRST = "Aisha Bruno Carla Dev Elena Farid Grace Hugo Ines Jonas Kavya Liam Mara Nils Olga Pablo Qing Rosa Samir Tara Umar Vera Wim Xenia Yusuf Zoe Anton Bela Chen Dora".split()
LAST = "Almeida Bauer Costa Dietz Eriksen Fischer Gupta Haas Ivanov Jansen Keller Lopez Moreau Novak Okafor Petrov Quinn Rossi Sato Tanaka Ueda Varga Weber Xu Yilmaz Zimmer Khan Silva Nair Brandt".split()
TEAMS = [("Finance", "FIN", 10, "Accountant"), ("Sales", "SAL", 14, "Account Manager"), ("Engineering", "ENG", 16, "Software Engineer"),
         ("HR", "HR", 5, "HR Partner"), ("Legal", "LEG", 4, "Counsel"), ("IT", "IT", 5, "System Administrator"), ("Marketing", "MKT", 6, "Marketing Specialist")]
SERVERS = {"SRV-DC-01": "domain controller", "SRV-FILE-01": "file server", "SRV-DB-01": "customer database", "SRV-WEB-01": "public web shop",
           "SRV-BACKUP-01": "nightly backup of all servers to backup.northwind.example", "SRV-SCAN-01": "vulnerability scanner of the IT security team",
           "SRV-CI-01": "build and deployment pipeline", "SRV-MGMT-01": "device management, sends scripts to all workstations", "SRV-REPORT-01": "monthly reports"}
PROGRAMS = {"Finance": ["excel.exe", "ledger.exe"], "Sales": ["crm.exe", "powerpnt.exe"], "Engineering": ["code.exe", "git.exe", "python.exe"], "HR": ["people.exe", "winword.exe"],
            "Legal": ["winword.exe", "acrobat.exe"], "IT": ["powershell.exe", "mstsc.exe"], "Marketing": ["photo.exe", "powerpnt.exe"]}
SITES = {"mail.northwind.example": "192.0.2.20", "news.example": "192.0.2.51", "maps.example": "192.0.2.52", "docs.northwind.example": "192.0.2.21", "search.example": "192.0.2.53",
         "video.example": "192.0.2.54", "crm.northwind.example": "192.0.2.22", "code.northwind.example": "192.0.2.23", "travel.example": "192.0.2.55"}
PARTNERS = {"orders@contoso-paper.example": "Order confirmation", "billing@fabrikam-supplies.example": "Invoice", "support@adatum-cloud.example": "Your support request",
            "jobs@talentpool.example": "New applications", "news@trade-weekly.example": "This week in trade"}


class World:
    def __init__(self, seed=7):
        self.rng = random.Random(seed)
        self.rows = {t: [] for t in TABLES}
        self._people()
        self._servers()
        self._routine()

    # ---------- helpers that the cases use too ----------

    def add(self, table, time, **fields):
        """Add an event. It gets its id later, in order of time, so ids do not show which events belong to a case."""
        row = {"time": time, **fields}
        self.rows[table].append(row)
        return row

    def ticket(self, opened, requester, kind, text):
        self.rows["tickets"].append(row := {"time": opened, "requester": requester, "kind": kind, "text": text})
        return row

    def user(self, department, n):
        return [u for u in self.rows["users"] if u["department"] == department][n]

    def host(self, user):
        return next(h for h in self.rows["hosts"] if h["owner"] == user["username"])

    def note_ip(self, ip, country, note):
        self.rows["ip_info"].append({"ip": ip, "country": country, "note": note})

    def login(self, time, user, target, ip, country, method="sso", result="success"):
        return self.add("auth", time, username=user, target=target, source_ip=ip, country=country, method=method, result=result)

    def run(self, time, host, user, parent, process, command="", signer="Microsoft"):
        return self.add("process", time, hostname=host, username=user, parent=parent, process=process, command_line=command or process, signer=signer)

    def connect(self, time, host, process, ip, name, port=443, out=0, back=0):
        r = self.rng
        return self.add("network", time, hostname=host, process=process, dest_ip=ip, dest_name=name, dest_port=port,
                        bytes_out=out or r.randrange(500, 40_000), bytes_in=back or r.randrange(2_000, 900_000))

    def mail(self, time, sender, recipient, subject, attachment="", link=""):
        return self.add("email", time, sender=sender, recipient=recipient, subject=subject, attachment=attachment, link=link)

    def cloud(self, time, identity, ip, action, resource, result="success"):
        return self.add("cloud", time, identity=identity, source_ip=ip, action=action, resource=resource, result=result)

    def file(self, time, host, user, action, path, count=1, size=0):
        return self.add("files", time, hostname=host, username=user, action=action, path=path, file_count=count, bytes=size or count * self.rng.randrange(20_000, 400_000))

    # ---------- normal life ----------

    def _people(self):
        r, n = self.rng, 0
        names = r.sample([(f, l) for f in FIRST for l in LAST], 60)
        for department, short, size, title in TEAMS:
            for i in range(size):
                first, last = names[n]
                n += 1
                username = f"{first[0]}{last}{n:02d}".lower()
                country = r.choice(["DE", "DE", "DE", "NL", "IN"])
                self.rows["users"].append({"username": username, "name": f"{first} {last}", "department": department, "title": title,
                                           "home_ip": f"203.0.113.{100 + n}", "home_country": country})
                self.rows["hosts"].append({"hostname": f"WS-{short}-{i + 1:02d}", "ip": f"10.1.{n // 50}.{n + 10}", "kind": "workstation", "owner": username, "purpose": department})
        for i, (name, purpose) in enumerate(SERVERS.items()):
            self.rows["hosts"].append({"hostname": name, "ip": f"10.2.0.{10 + i}", "kind": "server", "owner": "IT", "purpose": purpose})
        self.note_ip("192.0.2.10", "DE", "company VPN exit Frankfurt")
        self.note_ip("192.0.2.11", "IN", "company VPN exit Mumbai")
        self.note_ip("192.0.2.12", "NL", "company VPN exit Amsterdam")
        self.note_ip("192.0.2.30", "DE", "backup.northwind.example, company backup storage")

    def _servers(self):
        r = self.rng
        for day in range(7):
            base = START + timedelta(days=day)
            for i, name in enumerate(SERVERS):
                for minute in range(0, 1440, 20):
                    t = base + timedelta(minutes=minute + i, seconds=r.randrange(60))
                    self.run(t, name, "SYSTEM", "services.exe", "healthcheck.exe", "healthcheck.exe --quick", "Northwind IT")
                    if minute % 60 == 0:
                        self.connect(t, name, "healthcheck.exe", "10.2.0.17", "SRV-MGMT-01", 8443, r.randrange(800, 2_000), r.randrange(300, 900))
            for hour, account, target in ((1, "svc_backup", "SRV-BACKUP-01"), (4, "svc_deploy", "SRV-CI-01"), (5, "svc_report", "SRV-REPORT-01")):
                if account != "svc_report":  # the case about its password writes these logins itself
                    host = next(h for h in self.rows["hosts"] if h["hostname"] == target)
                    self.login(base + timedelta(hours=hour, minutes=r.randrange(9)), account, target, host["ip"], "internal", "service")
            t = base + timedelta(hours=2, minutes=r.randrange(4))
            self.run(t, "SRV-BACKUP-01", "svc_backup", "taskschd.exe", "backupjob.exe", "backupjob.exe --all --to backup.northwind.example", "Northwind IT")
            self.connect(t + timedelta(minutes=2), "SRV-BACKUP-01", "backupjob.exe", "192.0.2.30", "backup.northwind.example", 443, r.randrange(180, 230) * 10 ** 9, 5_000_000)
            for hour in (10, 14, 17):  # deployments by the pipeline
                if day < 5:
                    t = base + timedelta(hours=hour, minutes=r.randrange(50))
                    for action, resource in (("GetObject", "bucket/releases"), ("UpdateService", "service/web-shop"), ("PutObject", "bucket/releases")):
                        t += timedelta(seconds=r.randrange(5, 50))
                        self.cloud(t, "svc_deploy", "10.2.0.16", action, resource)
        for i in range(24):
            u = r.choice(self.rows["users"])
            self.ticket(START + timedelta(hours=r.randrange(-40, 120)), u["username"], "request", r.choice([
                "New monitor for my desk, please.", "Printer on the second floor is out of paper.", "Please install the PDF reader on my computer.",
                "I need access to the shared folder of my team.", "My headset does not work in calls.", "Please extend the mailbox quota."]))

    def _routine(self):
        r = self.rng
        for day in range(5):
            for u in [u for u in self.rows["users"] if u["department"]]:
                if r.random() < 0.08:
                    continue  # day off
                host, name = self.host(u), u["username"]
                t = START + timedelta(days=day, hours=7, minutes=r.randrange(130), seconds=r.randrange(60))
                if r.random() < 0.09:
                    self.login(t - timedelta(seconds=r.randrange(8, 30)), name, host["hostname"], host["ip"], "internal", "interactive", "wrong password")
                self.login(t, name, host["hostname"], host["ip"], "internal", "interactive")
                if r.random() < 0.35:
                    self.login(t + timedelta(minutes=3), name, "vpn", u["home_ip"], u["home_country"], "vpn")
                self.login(t + timedelta(minutes=4), name, "webmail", host["ip"], "internal", "sso")
                self.add("auth", t + timedelta(minutes=4, seconds=9), username=name, target="webmail", source_ip=host["ip"], country="internal", method="mfa", result="approved")
                for _ in range(r.randrange(14, 26)):
                    at = t + timedelta(minutes=r.randrange(5, 540), seconds=r.randrange(60))
                    program = r.choice(["outlook.exe", "chrome.exe", "chrome.exe", "teams.exe", *PROGRAMS[u["department"]]])
                    self.run(at, host["hostname"], name, "explorer.exe", program)
                for _ in range(r.randrange(20, 34)):
                    at = t + timedelta(minutes=r.randrange(5, 540), seconds=r.randrange(60))
                    site = r.choice(list(SITES))
                    self.connect(at, host["hostname"], "chrome.exe", SITES[site], site)
                for _ in range(r.randrange(3, 9)):
                    at = t + timedelta(minutes=r.randrange(5, 540), seconds=r.randrange(60))
                    if r.random() < 0.3:
                        sender, subject = r.choice(list(PARTNERS.items()))
                        self.mail(at, sender, f"{name}@northwind.example", f"{subject} {r.randrange(1000, 9999)}")
                    else:
                        other = r.choice(self.rows["users"])["username"]
                        self.mail(at, f"{other}@northwind.example", f"{name}@northwind.example", r.choice(["Meeting notes", "Question about tomorrow", "Draft for review", "Lunch?", "Numbers for October"]))
                for _ in range(r.randrange(1, 5)):
                    at = t + timedelta(minutes=r.randrange(5, 540), seconds=r.randrange(60))
                    self.file(at, "SRV-FILE-01", name, r.choice(["read", "read", "write"]), f"\\\\SRV-FILE-01\\{u['department']}", r.randrange(1, 12))

    # ---------- database ----------

    def save(self, path):
        """Write everything to SQLite and give each row its id."""
        path.unlink(missing_ok=True)
        with sqlite3.connect(path) as db:
            for table, columns in TABLES.items():
                db.execute(f"CREATE TABLE {table} ({columns})")
                rows = self.rows[table]
                if table in PREFIX:
                    key = "ticket_id" if table == "tickets" else "event_id"
                    rows.sort(key=lambda row: row["time"])
                    for i, row in enumerate(rows):
                        row[key] = f"{PREFIX[table]}-{1001 + i if table == 'tickets' else 100_001 + i}"
                names = [c.split()[0] for c in columns.split(", ")]
                source = {"opened": "time"} if table == "tickets" else {}
                db.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(names))})",
                               [[v.strftime("%Y-%m-%d %H:%M:%S") if isinstance(v := row[source.get(n, n)], datetime) else v for n in names] for row in rows])
            for table, column in (("auth", "username"), ("auth", "source_ip"), ("process", "hostname"), ("network", "hostname"), ("email", "recipient")):
                db.execute(f"CREATE INDEX {table}_{column} ON {table} ({column}, time)")
        db.close()
