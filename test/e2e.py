#!/usr/bin/env python3
"""Плагин + встроенные программы против настоящего L2TP/IPsec-сервера в соседнем netns.

Только для одноразовой CI-машины: запускается от root, пишет в /etc и /data.
Аргументы: бинарник плагина, папка с charon/swanctl/xl2tpd/pppd.
"""
import json, os, pathlib, shutil, struct, subprocess, sys, time

plugin_bin, native = map(pathlib.Path, sys.argv[1:3])
PLUGIN = pathlib.Path("/data/opt/jarvisd/plugins/l2tp-ipsec")
WORK = pathlib.Path("/tmp/e2e")
PSK, USER, PASSWORD = "e2e-shared-key", "tester", 'pa"ss word'


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout


def server():
    WORK.mkdir(exist_ok=True)
    sh("ip netns add srv")
    sh("ip link add veth0 type veth peer name veth1 netns srv")
    sh("ip addr add 10.55.0.2/24 dev veth0 && ip link set veth0 up")
    sh("ip -n srv addr add 10.99.1.1/32 dev lo")  # подсеть «за сервером»
    sh("ip -n srv addr add 10.55.0.1/24 dev veth1 && ip -n srv link set veth1 up && ip -n srv link set lo up")
    pathlib.Path("/etc/ipsec.conf").write_text(
        "conn l2tp\n keyexchange=ikev1\n authby=secret\n type=transport\n left=10.55.0.1\n"
        " leftprotoport=17/1701\n right=%any\n rightprotoport=17/%any\n"
        " ike=aes256-sha1-modp2048!\n esp=aes256-sha1!\n auto=add\n")
    pathlib.Path("/etc/ipsec.secrets").write_text(f'%any %any : PSK "{PSK}"\n')
    pathlib.Path("/etc/ppp/chap-secrets").write_text('"tester" l2tpd "pa\\"ss word" *\n')
    (WORK / "xl2tpd.conf").write_text(
        "[global]\nlisten-addr = 10.55.0.1\nforce userspace = yes\n\n[lns default]\n"
        "ip range = 10.99.0.10-10.99.0.20\nlocal ip = 10.99.0.1\nrequire chap = yes\nrefuse pap = yes\n"
        f"require authentication = yes\nname = l2tpd\npppoptfile = {WORK}/ppp.server\nlength bit = yes\n")
    (WORK / "ppp.server").write_text(
        "require-mschap-v2\nauth\nname l2tpd\nnoccp\nnodefaultroute\nnoproxyarp\nmtu 1280\nmru 1280\n"
        f"logfile {WORK}/ppp.server.log\n")
    sh("ip netns exec srv ipsec start")
    time.sleep(3)
    sh(f"ip netns exec srv xl2tpd -c {WORK}/xl2tpd.conf -p {WORK}/xl2tpd.pid -C {WORK}/l2tp.ctl")


class Plugin:
    def __init__(self, settings):
        shutil.rmtree(PLUGIN, ignore_errors=True)
        (PLUGIN / "data").mkdir(parents=True)
        shutil.copy(plugin_bin, PLUGIN / "plugin")
        for name in ["charon", "swanctl", "xl2tpd", "pppd"]:
            shutil.copy(native / name, PLUGIN / name)
            (PLUGIN / name).chmod(0o644)  # так их распаковывает ядро
        self.p = subprocess.Popen([PLUGIN / "plugin"], cwd=PLUGIN / "data", env={},
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert self.call("init", {"api": 1, "info": {}, "settings": settings})["api"] == 1

    def call(self, method, params=None):
        data = json.dumps({"method": method, "params": params}).encode()
        self.p.stdin.write(struct.pack("<I", len(data)) + data)
        self.p.stdin.flush()
        size = struct.unpack("<I", self.p.stdout.read(4))[0]
        reply = json.loads(self.p.stdout.read(size))
        assert "error" not in reply, reply
        return reply["result"]

    def action(self, name):
        return self.call("panel.action", {"action": name})["message"]

    def connect(self):
        self.action("connect")
        end = time.time() + 90
        while time.time() < end:
            status = self.action("status")
            if "подключается" not in status:
                print(" ", status)
                return status
            time.sleep(1)
        raise AssertionError("подключение зависло")


def ours():
    return sh(f"pgrep -af '^{PLUGIN}/(charon|xl2tpd|pppd)' || true").strip()


def main():
    server()
    good = {"server": "10.55.0.1", "username": USER, "password": PASSWORD, "psk": PSK, "routes": "10.99.0.1\n10.99.1.0/24"}
    vpn = Plugin(good)
    check = vpn.action("check")
    print(check)
    assert "на месте" in check

    print("неверный общий ключ")
    vpn.call("configure", {**good, "psk": "wrong"})
    status = vpn.connect()
    assert "не подключён" in status, status
    assert not (PLUGIN / "data/ppp.log").exists(), "L2TP стартовал без IPsec"

    print("неверный пароль")
    vpn.call("configure", {**good, "password": "wrong"})
    status = vpn.connect()
    assert "логин или пароль" in status, status

    for attempt in (1, 2):
        print("рабочее подключение", attempt)
        vpn.call("configure", good)
        capture = subprocess.Popen(["tcpdump", "-n", "-i", "veth0", "-Q", "out", "-w", f"{WORK}/out.pcap"],
                                   stderr=subprocess.DEVNULL)
        time.sleep(1)
        status = vpn.connect()
        assert "VPN подключён: ppp" in status, status
        sh("ping -c 3 -W 3 10.99.0.1")
        sh("ping -c 3 -W 3 10.99.1.1")
        assert "dev ppp" in sh("ip route get 10.99.1.1")
        time.sleep(1)
        capture.terminate()
        capture.wait()
        wire = sh(f"tcpdump -n -r {WORK}/out.pcap")
        assert "ESP" in wire, wire
        assert ".1701" not in wire, "L2TP ушёл открытым текстом:\n" + wire
        assert PASSWORD not in ours() and PSK not in ours()
        vpn.action("disconnect")
        time.sleep(3)
        assert not ours(), ours()
        assert "10.99." not in sh("ip route"), sh("ip route")
        assert not (PLUGIN / "data/swanctl.conf").exists()
        assert not (PLUGIN / "data/ppp.options").exists()

    print("сервер L2TP молчит: плагин сообщает счётчики IPsec")
    sh(f"kill $(cat {WORK}/xl2tpd.pid)")
    time.sleep(1)
    status = vpn.connect()
    assert "получено: 0" in status and "отправлено пакетов: 0" not in status, status
    assert "на интерфейсе: 0." in status, status
    print((PLUGIN / "data/sa.log").read_text())
    vpn.action("disconnect")
    time.sleep(3)
    sh(f"ip netns exec srv xl2tpd -c {WORK}/xl2tpd.conf -p {WORK}/xl2tpd.pid -C {WORK}/l2tp.ctl")
    time.sleep(1)

    print("ответы приходят, но теряются на клиенте: ESP виден на интерфейсе")
    sh("iptables -I INPUT -p udp --dport 1701 -j DROP")
    status = vpn.connect()
    sh("iptables -D INPUT -p udp --dport 1701 -j DROP")
    assert "на интерфейсе: " in status and "на интерфейсе: 0." not in status, status
    vpn.action("disconnect")
    time.sleep(3)

    print("весь трафик через VPN, правила системы обходят main")
    sh("ip -n srv addr add 1.1.1.1/32 dev lo")
    sh("ip route add default via 10.55.0.1 dev veth0 table 100")
    sh("ip rule add pref 10000 to 1.1.1.1 lookup 100")
    before = sh("ip route"), sh("ip rule")
    vpn.call("configure", {**good, "full_tunnel": "true", "routes": ""})
    status = vpn.connect()
    routes, rules = sh("ip route"), sh("ip rule")
    probe = sh("ip route get 1.1.1.1", check=False)
    reached = subprocess.run(["ping", "-c", "3", "-W", "3", "1.1.1.1"], capture_output=True).returncode
    vpn.action("disconnect")  # сразу: пока туннель жив, у runner нет интернета
    time.sleep(3)
    assert "VPN подключён" in status, status
    assert "0.0.0.0/1 dev ppp" in routes and "128.0.0.0/1 dev ppp" in routes, routes
    assert "10.55.0.1 dev veth0" in routes and "9000:" in rules, routes + rules
    assert "dev ppp" in probe and reached == 0, probe
    assert (sh("ip route"), sh("ip rule")) == before, sh("ip route") + sh("ip rule")
    sh("ip rule del pref 10000 && ip route flush table 100")

    print("выключение плагина при живом туннеле")
    assert "VPN подключён" in vpn.connect()
    vpn.p.stdin.write(struct.pack("<I", 21) + b'{"method":"shutdown"}')
    vpn.p.stdin.flush()
    vpn.p.wait(timeout=2)
    time.sleep(1)
    assert not ours(), ours()
    print("OK")


try:
    main()
except BaseException:
    for f in [*(PLUGIN / "data").glob("*.log"), *WORK.glob("*.log")]:
        print(f"===== {f}\n{f.read_text(errors='replace')[-6000:]}")
    print(sh("journalctl --no-pager -n 120 | grep -E 'charon|xl2tpd|pppd' || true", check=False))
    raise
