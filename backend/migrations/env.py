import sys
from pathlib import Path
# alembic.ini's prepend_sys_path is split at spaces, so a folder such as C:\Users\First Last would not work.
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from alembic import context
from app.core.database import engine,Base
import app.models
def run():
    with engine.connect() as connection:
        context.configure(connection=connection,target_metadata=Base.metadata,render_as_batch=engine.dialect.name=='sqlite')
        with context.begin_transaction():context.run_migrations()
run()
