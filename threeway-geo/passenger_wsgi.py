# -*- coding: utf-8 -*-
"""
passenger_wsgi.py
-----------------
Plesk(Passenger) 환경에서 이 파일을 자동으로 읽어 Flask 앱을 실행합니다.
사장님이 이 파일을 직접 수정하실 일은 없습니다. 그냥 이 자리에 있기만 하면 됩니다.

동작 방식:
  Plesk의 "Python 앱" 기능이 이 파일을 실행 → 여기서 app.py의 Flask 앱을 불러옴
  → Passenger가 웹 요청을 그 Flask 앱으로 전달
"""

from app import app as application  # Passenger는 "application"이라는 이름을 찾습니다.
