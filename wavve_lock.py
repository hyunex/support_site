"""Wavve 프로필 잠금 비밀번호 지원.

wavve.pyf는 2단계 로그인(/v1/signin)에 잠금 비밀번호를 보내지 않는다.
모듈을 수정하지 않고, 로그인 갱신 중에 나가는 2단계 요청에만
profile_lock_password 항목을 추가한다. 비밀번호가 비어 있으면 아무것도 바꾸지 않는다.
"""
import contextvars
import functools
import time
import urllib.parse

from .setup import logger


class WavveProfileLock:

    SIGNIN_HOST = 'account-api.wavve.com'
    SIGNIN_PATH = '/v1/signin'
    FIELD = 'profile_lock_password'

    password = ''
    # 잠금 비밀번호를 보냈는데도 거절된 계정. 틀린 비밀번호의 반복 전송을 막는다.
    rejected = {}
    _active = contextvars.ContextVar('wavve_profile_lock_account', default=None)

    @classmethod
    def configure(cls, support_wavve, password: str | None) -> bool:
        """SupportWavve.initialize() 전에 호출한다. 거절 기록도 초기화한다."""
        cls.password = (password or '').strip()
        cls.rejected = {}
        try:
            api_class = support_wavve.initialize.__func__.__globals__['WavveAPI']
            if '_profile_lock_installed' not in vars(api_class):
                refresh = cls._wrap_refresh(api_class._refresh_credential)
                create = cls._wrap_create_session(api_class._create_session)
                api_class._refresh_credential = refresh
                api_class._create_session = create
                api_class._profile_lock_installed = True
            return True
        except Exception as e:
            # 원본 구조가 바뀌어도 나머지 기능은 그대로 동작해야 한다.
            if cls.password:
                logger.error(f'Wavve 프로필 잠금 비밀번호를 적용할 수 없습니다: {e!r}')
            return False

    @classmethod
    def _wrap_refresh(cls, original):
        @functools.wraps(original)
        def _refresh_credential(api, account):
            if not cls.password:
                return original(api, account)
            if account.name in cls.rejected:
                account.last_refresh_at = time.time()
                return False
            token = cls._active.set(account.name)
            try:
                return original(api, account)
            finally:
                cls._active.reset(token)
        return _refresh_credential

    @classmethod
    def _wrap_create_session(cls, original):
        @functools.wraps(original)
        def _create_session(api, *args, **kwds):
            session = original(api, *args, **kwds)
            send = session.request

            @functools.wraps(send)
            def request(method, url, *args, **kwds):
                name = cls._active.get()
                password = cls.password
                if not (name and password and cls._is_signin(url) and isinstance(kwds.get('json'), dict)):
                    return send(method, url, *args, **kwds)
                kwds['json'] = {**kwds['json'], cls.FIELD: password}
                response = send(method, url, *args, **kwds)
                cls._check(name, response)
                return response

            session.request = request
            return session
        return _create_session

    @classmethod
    def _is_signin(cls, url) -> bool:
        parsed = urllib.parse.urlsplit(str(url))
        return parsed.hostname == cls.SIGNIN_HOST and parsed.path.rstrip('/') == cls.SIGNIN_PATH

    @classmethod
    def _check(cls, name: str, response) -> None:
        """웨이브가 JSON으로 거절한 경우만 기록한다. IP 차단(HTML 403)이나 서버 오류는 제외."""
        if response.status_code not in (401, 403):
            return
        try:
            body = response.json()
            code = body.get('code')
            description = (body.get('data') or {}).get('description') or body.get('message')
        except Exception:
            return
        cls.rejected[name] = f'{code} {description}'
        logger.error(
            f"Wavve 프로필 잠금 로그인이 거절되었습니다: account='{name}' code='{code}' description='{description}' "
            "설정을 다시 저장하거나 Credential 갱신 버튼을 누를 때까지 자동 갱신을 멈춥니다."
        )
