#!/usr/bin/env python3
"""Плагин против настоящего L2TP/IPsec-сервера (strongSwan + xl2tpd + pppd) в соседнем netns.

Только для одноразовой CI-машины: запускается от root и пишет в /etc.
Аргумент: бинарник плагина.
"""
import json, pathlib, shutil, struct, subprocess, sys, time

plugin_bin = pathlib.Path(sys.argv[1]).resolve()
PLUGIN = pathlib.Path("/tmp/e2e-plugin")
WORK = pathlib.Path("/tmp/e2e")
PSK, USER, PASSWORD = "e2e-shared-key", "tester", 'pa"ss word'


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout


def ipsec_conf(ike, esp):
    pathlib.Path("/etc/ipsec.conf").write_text(
        "conn l2tp\n keyexchange=ikev1\n authby=secret\n type=transport\n left=10.55.0.1\n"
        " leftprotoport=17/1701\n right=%any\n rightprotoport=17/%any\n"
        f" ike={ike}!\n esp={esp}!\n dpddelay=5s\n dpdaction=clear\n auto=add\n")


def ppp_server(auth):
    (WORK / "ppp.server").write_text(
        f"{auth}\nauth\nname l2tpd\nnoccp\nnodefaultroute\nnoproxyarp\nmtu 1280\nmru 1280\n"
        f"logfile {WORK}/ppp.server.log\n")


def l2tp_start():
    sh(f"ip netns exec srv xl2tpd -c {WORK}/xl2tpd.conf -p {WORK}/xl2tpd.pid -C {WORK}/l2tp.ctl")
    time.sleep(1)


def server():
    WORK.mkdir(exist_ok=True)
    sh("ip netns add srv")
    sh("ip link add veth0 type veth peer name veth1 netns srv")
    sh("ip addr add 10.55.0.2/24 dev veth0 && ip link set veth0 up")
    sh("ip -n srv addr add 10.99.1.1/32 dev lo && ip -n srv addr add 1.1.1.1/32 dev lo")  # «за сервером»
    sh("ip -n srv addr add 10.55.0.1/24 dev veth1 && ip -n srv link set veth1 up && ip -n srv link set lo up")
    ipsec_conf("aes256-sha1-modp2048", "aes256-sha1")
    pathlib.Path("/etc/ipsec.secrets").write_text(f'%any %any : PSK "{PSK}"\n')
    pathlib.Path("/etc/ppp/chap-secrets").write_text('"tester" l2tpd "pa\\"ss word" *\n')
    pathlib.Path("/etc/ppp/pap-secrets").write_text('"tester" l2tpd "pa\\"ss word" *\n')
    (WORK / "xl2tpd.conf").write_text(
        "[global]\nlisten-addr = 10.55.0.1\nforce userspace = yes\n\n[lns default]\n"
        "ip range = 10.99.0.10-10.99.0.20\nlocal ip = 10.99.0.1\n"
        f"name = l2tpd\npppoptfile = {WORK}/ppp.server\nlength bit = yes\n")
    ppp_server("require-mschap-v2")
    sh("ip netns exec srv ipsec start")
    time.sleep(3)
    l2tp_start()


class Plugin:
    def __init__(self, settings):
        shutil.rmtree(PLUGIN, ignore_errors=True)
        (PLUGIN / "data").mkdir(parents=True)
        shutil.copy(plugin_bin, PLUGIN / "plugin")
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


def traffic():
    sh("ping -c 3 -W 3 10.99.0.1")
    sh("ping -c 3 -W 3 10.99.1.1")
    sh("ping -c 3 -W 3 -s 1200 1.1.1.1")


def clean(vpn, before):
    vpn.action("disconnect")
    time.sleep(2)
    after = sh("ip route"), sh("ip rule")
    assert after == before, after
    assert "l2tpn" not in sh("ip -o link"), sh("ip -o link")


def main():
    server()
    before = sh("ip route"), sh("ip rule")
    good = {"server": "10.55.0.1", "username": USER, "password": PASSWORD, "psk": PSK}
    vpn = Plugin(good)
    check = vpn.action("check")
    print(check)
    assert "на месте" in check

    print("неверный общий ключ")
    vpn.call("configure", {**good, "psk": "wrong"})
    status = vpn.connect()
    assert "общий ключ" in status or "PSK" in status, status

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
        assert "VPN подключён: l2tpn" in status, status
        routes = sh("ip route")
        probe = sh("ip route get 10.99.1.1")
        traffic()
        time.sleep(1)
        capture.terminate()
        capture.wait()
        wire = sh(f"tcpdump -n -r {WORK}/out.pcap ip")  # IPv6 самого veth не в счёт
        clean(vpn, before)
        assert "0.0.0.0/1 dev l2tpn" in routes and "dev l2tpn" in probe, routes + probe
        assert "ESP" in wire, wire
        assert ".1701" not in wire and "ICMP" not in wire, "ушло открытым текстом:\n" + wire

    print("смена ключей ESP и DPD сервера")
    vpn.call("configure", {**good, "rekey_seconds": "6"})
    assert "VPN подключён" in vpn.connect()
    for _ in range(3):
        time.sleep(7)
        traffic()
    status = vpn.action("status")
    clean(vpn, before)
    assert "VPN подключён" in status, status

    print("правила системы обходят main")
    sh("ip route add default via 10.55.0.1 dev veth0 table 100 && ip rule add pref 10000 to 1.1.1.1 lookup 100")
    ruled = sh("ip route"), sh("ip rule")
    vpn.call("configure", good)
    status = vpn.connect()
    rules, probe = sh("ip rule"), sh("ip route get 1.1.1.1", check=False)
    clean(vpn, ruled)
    sh("ip rule del pref 10000 && ip route flush table 100")
    assert "VPN подключён" in status and "8999:" in rules and "dev l2tpn" in probe, status + rules + probe

    for auth, ike, esp in [("require-chap", "aes256-sha256-modp2048", "aes256-sha256"),
                           ("require-pap", "aes128-sha1-modp2048", "aes128-sha1")]:
        print(auth, ike, esp)
        ipsec_conf(ike, esp)
        ppp_server(auth)
        sh("ip netns exec srv ipsec reload")
        time.sleep(2)
        status = vpn.connect()
        assert "VPN подключён" in status, status
        traffic()
        clean(vpn, before)

    print("сервер L2TP молчит")
    sh(f"kill $(cat {WORK}/xl2tpd.pid)")
    time.sleep(1)
    status = vpn.connect()
    assert "получено: 0" in status or "не отвечает" in status, status
    vpn.action("disconnect")
    ppp_server("require-mschap-v2")
    l2tp_start()

    print("отмена во время подключения")
    vpn.call("configure", {**good, "server": "10.55.0.77"})
    vpn.action("connect")
    time.sleep(1)
    assert "отменено" in vpn.action("disconnect")
    time.sleep(1)

    print("выключение плагина при живом туннеле")
    vpn.call("configure", good)
    assert "VPN подключён" in vpn.connect()
    vpn.p.stdin.write(struct.pack("<I", 21) + b'{"method":"shutdown"}')
    vpn.p.stdin.flush()
    vpn.p.wait(timeout=2)
    assert (sh("ip route"), sh("ip rule")) == before, sh("ip route")
    print("OK")


try:
    main()
except BaseException:
    for f in WORK.glob("*.log"):
        print(f"===== {f}\n{f.read_text(errors='replace')[-6000:]}")
    print(sh("journalctl --no-pager -n 250 | grep -E 'charon|xl2tpd|pppd' || true", check=False))
    raise
