// Synthetic data only. Addresses are from documentation ranges.
export const demoUrl = "http://paypa1-secure-login.verify.top/account";
export const demoMessage = "Dear customer, URGENT: your account is suspended. Verify your password within 24 hours at http://bit.ly/verify-now to claim your refund.";
export const demoCode = `import subprocess, hashlib, pickle

DEBUG = True
db_password = "demo-only-not-real-123"

def run(user_input, cursor, blob):
    subprocess.run("ping " + user_input, shell=True)
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    pickle.loads(blob)
    return eval(user_input)
`;
export const demoLog = [
  ...Array.from({ length: 7 }, (_, i) => `Dec 22 09:1${i}:02 web sshd[411]: Failed password for admin from 203.0.113.50 port 4${i}22 ssh2`),
  "Dec 22 09:18:40 web sshd[411]: Accepted password for admin from 203.0.113.50 port 4999 ssh2",
  "Dec 22 09:20:11 web sudo: admin : COMMAND=/usr/sbin/useradd backup2",
  "Dec 22 09:41:00 web sshd[500]: Accepted publickey for deploy from 198.51.100.7 port 50000 ssh2",
  ...Array.from({ length: 6 }, (_, i) => `Dec 22 10:0${i}:00 web sshd[612]: Failed password for root from 198.51.100.99 port 33${i} ssh2`),
].join("\n");
