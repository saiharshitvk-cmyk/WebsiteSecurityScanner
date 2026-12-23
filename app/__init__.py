
from pathlib import Path

from flask import Flask

from config import Config
from app.extensions import db


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)

    from app.routes import scanner_bp
    app.register_blueprint(scanner_bp)

    with app.app_context():
        from app import models
        db.create_all()

    return app
