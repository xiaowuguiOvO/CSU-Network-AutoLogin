from __future__ import annotations

import threading

import requests
from urllib.parse import urlparse
from PySide6.QtCore import QObject, Signal, Slot

from .config import Config
from .portal import (
    build_login_url,
    build_login_url_v4,
    create_direct_session,
    get_portal_defaults,
    internet_is_confirmed,
    login_once,
    login_already_online,
    login_credentials_rejected,
    normalize_user_account,
    probe_ipconfig_ipv4,
    probe_ipconfig_wlan_mac,
    probe_wlan_user_ip,
    test_internet,
)


def _resolve_portal_settings(cfg: Config):
    defaults = get_portal_defaults(cfg.portal_type)
    probe_url = cfg.portal_probe_url or defaults.probe_url
    login_url = cfg.portal_login_url or defaults.login_url
    js_version = cfg.portal_js_version or defaults.js_version
    extra_params = cfg.portal_extra_params or defaults.extra_params
    referer = cfg.portal_referer or defaults.referer
    return defaults, probe_url, login_url, js_version, extra_params, referer


class AutoConnectWorker(QObject):
    log = Signal(str)
    status = Signal(str)
    ip_resolved = Signal(str)
    running = Signal(bool)
    finished = Signal()

    def __init__(self, cfg: Config):
        super().__init__()
        self._cfg = cfg
        self._stop = threading.Event()
        self._session = create_direct_session()

    def update_config(self, cfg: Config) -> None:
        self._cfg = cfg

    def stop(self) -> None:
        self._stop.set()

    @Slot()
    def run(self) -> None:
        validated = False

        def report_failure(status: str, detail: str) -> None:
            # Portal messages can echo input. Never put credentials in logs.
            for secret in (self._cfg.user_password, self._cfg.user_account):
                if secret:
                    detail = detail.replace(secret, "[redacted]")
            self.log.emit(" ".join(detail.split())[:400])
            self.status.emit(status)

        try:
            if not self._cfg.user_account.strip() or not self._cfg.user_password:
                report_failure("启动失败：账号密码为空", "请填写账号和密码后再启动服务")
                return
            while not self._stop.is_set():
                cfg = self._cfg
                interval = max(5, int(cfg.interval_sec))

                try:
                    verbose = cfg.mode != "detect"

                    def _log(msg: str, force: bool = False) -> None:
                        if verbose or force:
                            self.log.emit(msg)

                    if validated and cfg.mode == "detect":
                        # In detect mode, skip login if already online.
                        if internet_is_confirmed(self._session, timeout_sec=3.0, probe=test_internet):
                            self.status.emit("在线")
                            self._stop.wait(interval)
                            continue

                    self.status.emit("探测 IP...")
                    defaults, probe_url, login_url, js_version, extra_params, referer = _resolve_portal_settings(cfg)
                    fallback_host = None
                    if login_url:
                        fallback_host = urlparse(login_url).hostname
                    if not fallback_host and probe_url:
                        fallback_host = urlparse(probe_url).hostname
                    wlan_user_mac = None
                    if cfg.portal_type == "telecom":
                        ip = probe_ipconfig_ipv4()
                        wlan_user_mac = probe_ipconfig_wlan_mac()
                    else:
                        only_status = defaults.login_style == "lab"
                        ip = probe_wlan_user_ip(
                            self._session,
                            probe_url,
                            timeout_sec=3.0,
                            fallback_host=fallback_host,
                            allow_private=defaults.login_style != "lab",
                            only_status=only_status,
                        )
                    if not ip:
                        if not validated:
                            report_failure("启动失败：未获取到 IP", "未获取到校园网 IP，请检查网络连接后重试")
                            return
                        _log("未探测到 wlan_user_ip，等待重试", force=True)
                        self.status.emit("未探测到 IP")
                        self._stop.wait(interval)
                        continue

                    self.ip_resolved.emit(ip)
                    _log(f"wlan_user_ip={ip}")
                    if self._stop.is_set():
                        return
                    if validated:
                        _log("尝试重新认证校园网", force=True)
                    self.status.emit("登录中...")
                    if defaults.login_style == "lab":
                        url = build_login_url(
                            normalize_user_account(cfg.user_account, cfg.portal_type),
                            cfg.user_password,
                            ip,
                            js_version=js_version or "3.3.1",
                        )
                    else:
                        if not login_url:
                            if not validated:
                                report_failure("启动失败：未配置登录地址", "请配置校园网认证地址")
                                return
                            _log("未配置 PortalLoginUrl，无法登录", force=True)
                            self.status.emit("未配置登录地址")
                            self._stop.wait(interval)
                            continue
                        user_account = normalize_user_account(cfg.user_account, cfg.portal_type)
                        url = build_login_url_v4(
                            user_account,
                            cfg.user_password,
                            ip,
                            login_url=login_url,
                            wlan_user_mac=wlan_user_mac or "000000000000",
                            js_version=js_version or "4.1.3",
                            extra_params=extra_params,
                        )
                    res = login_once(self._session, url, timeout_sec=8.0, referer=referer or None)
                    if self._stop.is_set():
                        return
                    if res.ok:
                        if not validated:
                            validated = True
                            self.running.emit(True)
                            _log("账号认证通过，后台服务启动成功", force=True)
                        else:
                            _log("校园网认证成功", force=True)
                        self.status.emit("已认证")
                    else:
                        detail = res.msg_decoded or res.msg or "认证服务器未返回有效结果，请检查网络或认证地址"
                        if login_credentials_rejected(res):
                            report_failure("认证失败：账号或密码错误", f"账号或密码错误：{detail}")
                            return
                        already_online = login_already_online(res)
                        if not validated:
                            if already_online:
                                report_failure("未启动：密码尚未验证", "当前 IP 已在线，门户没有验证本次输入的密码。请先在认证网页手动注销，再启动服务完成认证")
                            else:
                                report_failure("启动失败：认证未通过", f"认证未通过：{detail}（ret_code={res.ret_code}）")
                            return
                        if already_online:
                            _log("门户报告已在线，但外网未连通；请检查网络类型，稍后重试", force=True)
                            self.status.emit("外网未连通：请检查网络类型")
                        else:
                            extra = ""
                            if res.ret_code is not None:
                                extra += f" ret_code={res.ret_code}"
                            report_failure("认证失败", f"认证失败{extra}：{detail}")

                except Exception as e:
                    report_failure("启动失败：网络或认证异常" if not validated else "异常", f"网络或认证异常：{type(e).__name__}")
                    if not validated:
                        return

                self._stop.wait(interval)
        finally:
            self.running.emit(False)
            self.finished.emit()


class OneShotWorker(QObject):
    finished = Signal(object)
    error = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self._fn = fn

    @Slot()
    def run(self) -> None:
        try:
            out = self._fn()
            self.finished.emit(out)
        except Exception as e:
            self.error.emit(str(e))
