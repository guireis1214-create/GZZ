from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from pathlib import Path
from datetime import datetime, timedelta
import sqlite3, secrets, hashlib, hmac, os

ROOT=Path(__file__).resolve().parent
DB_PATH=ROOT/'menuflow.db'
app=FastAPI(title='MenuFlow multi-restaurante',version='2.0')
app.add_middleware(CORSMiddleware,allow_origins=['*'],allow_credentials=True,allow_methods=['*'],allow_headers=['*'])

def db():
 c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def now(): return datetime.now().isoformat(timespec='seconds')
def pw_hash(pw,salt=None):
 salt=salt or secrets.token_hex(16); return salt+':'+hashlib.pbkdf2_hmac('sha256',pw.encode(),salt.encode(),180000).hex()
def verify(pw,stored):
 try: salt,h=stored.split(':',1); return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',pw.encode(),salt.encode(),180000).hex(),h)
 except: return False

def init():
 with db() as c:
  c.executescript('''
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL,email TEXT NOT NULL UNIQUE,phone TEXT DEFAULT '', password_hash TEXT NOT NULL,role TEXT NOT NULL,restaurant_id INTEGER,status TEXT NOT NULL DEFAULT 'Ativo',created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS restaurants(id INTEGER PRIMARY KEY,name TEXT NOT NULL,owner TEXT NOT NULL,email TEXT NOT NULL,phone TEXT DEFAULT '',address TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'Pendente',created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT NOT NULL,category TEXT DEFAULT 'Geral',price REAL NOT NULL,description TEXT DEFAULT '',ingredients TEXT DEFAULT '',prep_minutes INTEGER DEFAULT 15,available INTEGER DEFAULT 1,FOREIGN KEY(restaurant_id) REFERENCES restaurants(id));
  CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,customer_id INTEGER,customer TEXT NOT NULL,items_json TEXT NOT NULL,total REAL NOT NULL,status TEXT NOT NULL DEFAULT 'Aguardando',prep_minutes INTEGER DEFAULT 15,created_at TEXT NOT NULL,FOREIGN KEY(restaurant_id) REFERENCES restaurants(id));
  CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at TEXT NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id));
  CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT,category TEXT,quantity REAL,minimum REAL,expiry TEXT DEFAULT '');
  CREATE TABLE IF NOT EXISTS stock_movements(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,stock_id INTEGER,kind TEXT,quantity REAL,note TEXT,created_at TEXT);
  CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,name TEXT,role TEXT,phone TEXT,shift TEXT,hire_date TEXT,status TEXT);
  CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,order_id INTEGER,customer TEXT,amount REAL,method TEXT,status TEXT,created_at TEXT);
  CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY,restaurant_id INTEGER NOT NULL,description TEXT,amount REAL,created_at TEXT);
  CREATE TABLE IF NOT EXISTS product_stock(product_id INTEGER NOT NULL,stock_id INTEGER NOT NULL,quantity REAL NOT NULL CHECK(quantity>0),PRIMARY KEY(product_id,stock_id),FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE CASCADE,FOREIGN KEY(stock_id) REFERENCES stock(id) ON DELETE CASCADE);
  CREATE TABLE IF NOT EXISTS order_stock_items(id INTEGER PRIMARY KEY,order_id INTEGER NOT NULL,stock_id INTEGER NOT NULL,quantity REAL NOT NULL,restored INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(order_id) REFERENCES orders(id),FOREIGN KEY(stock_id) REFERENCES stock(id));
  ''')
  # support account provisioned by environment, rotate password after first login
  support_email=os.getenv('MENUFLOW_SUPPORT_EMAIL','support@menuflow.local').lower()
  existing_support=c.execute('SELECT id FROM users WHERE email=?',(support_email,)).fetchone()
  if not existing_support:
   support_pw=os.getenv('MENUFLOW_SUPPORT_PASSWORD') or secrets.token_urlsafe(18)
   if not os.getenv('MENUFLOW_SUPPORT_PASSWORD'):
    print('MENUFLOW SUPPORT INITIAL PASSWORD (save it now): '+support_pw)
   c.execute('INSERT INTO users(name,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?)',('MenuFlow Suporte',support_email,pw_hash(support_pw),'support','Ativo',now()))
init()

class Register(BaseModel): name:str; email:str; password:str=Field(min_length=8); phone:str=''
class RestaurantRequest(BaseModel): name:str; owner:str; email:str; password:str=Field(min_length=8); phone:str=''; address:str=''
class Login(BaseModel): email:str; password:str
class ProductIn(BaseModel): name:str; category:str='Geral'; price:float=Field(ge=0); description:str=''; ingredients:str=''; prep_minutes:int=15; available:bool=True
class OrderIn(BaseModel): items:list[dict]; customer_note:str=''; address:str=''; payment_method:str=''

def user_from(token):
 with db() as c:
  r=c.execute('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?',(token,now())).fetchone()
 if not r: raise HTTPException(401,'Sessão inválida ou expirada. Entre novamente.')
 return dict(r)
def auth(authorization:str=Header(default='')):
 if not authorization.startswith('Bearer '): raise HTTPException(401,'Faça login para continuar')
 return user_from(authorization[7:])
def role(*roles):
 def dep(u=Depends(auth)):
  if u['role'] not in roles: raise HTTPException(403,'Sem permissão para esta área')
  if u['status']!='Ativo': raise HTTPException(403,'Conta suspensa ou pendente')
  return u
 return dep
def tenant(u):
 if u['role']!='restaurant' or not u['restaurant_id']: raise HTTPException(403,'Área exclusiva do restaurante')
 with db() as c:
  r=c.execute('SELECT * FROM restaurants WHERE id=? AND status="Aprovado"',(u['restaurant_id'],)).fetchone()
 if not r: raise HTTPException(403,'Restaurante ainda não aprovado ou suspenso')
 return dict(r)
def query(sql,p=()):
 with db() as c: return [dict(x) for x in c.execute(sql,p).fetchall()]

def create_session(uid):
 token=secrets.token_urlsafe(36)
 with db() as c: c.execute('INSERT INTO sessions VALUES(?,?,?)',(token,uid,(datetime.now()+timedelta(days=7)).isoformat(timespec='seconds')))
 return token

@app.get('/api/health')
def health(): return {'status':'ok','app':'MenuFlow'}
@app.post('/api/register/client')
def reg_client(p:Register):
 email=p.email.lower().strip()
 if not email: raise HTTPException(400,'E-mail obrigatório')
 try:
  with db() as c: cur=c.execute('INSERT INTO users(name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,?)',(p.name,email,p.phone,pw_hash(p.password),'client','Ativo',now()))
 except sqlite3.IntegrityError: raise HTTPException(409,'E-mail já cadastrado')
 return {'ok':True}
@app.post('/api/register/restaurant')
def reg_rest(p:RestaurantRequest):
 email=p.email.lower().strip()
 try:
  with db() as c:
   cur=c.execute('INSERT INTO restaurants(name,owner,email,phone,address,status,created_at) VALUES(?,?,?,?,?,?,?)',(p.name,p.owner,email,p.phone,p.address,'Pendente',now())); rid=cur.lastrowid
   c.execute('INSERT INTO users(name,email,phone,password_hash,role,restaurant_id,status,created_at) VALUES(?,?,?,?,?,?,?,?)',(p.owner,email,p.phone,pw_hash(p.password),'restaurant',rid,'Ativo',now()))
 except sqlite3.IntegrityError: raise HTTPException(409,'E-mail já cadastrado')
 return {'ok':True,'status':'Pendente'}
@app.post('/api/login')
def login(p:Login):
 with db() as c: r=c.execute('SELECT * FROM users WHERE email=?',(p.email.lower().strip(),)).fetchone()
 if not r or not verify(p.password,r['password_hash']): raise HTTPException(401,'E-mail ou senha inválidos')
 if r['status']!='Ativo': raise HTTPException(403,'Conta suspensa')
 if r['role']=='restaurant':
  with db() as c: rest=c.execute('SELECT status FROM restaurants WHERE id=?',(r['restaurant_id'],)).fetchone()
  if not rest or rest['status']!='Aprovado': raise HTTPException(403,'Cadastro do restaurante aguarda aprovação do suporte')
 token=create_session(r['id']); return {'token':token,'role':r['role'],'name':r['name'],'restaurant_id':r['restaurant_id']}
@app.post('/api/logout')
def logout(u=Depends(auth),authorization:str=Header(default='')):
 with db() as c:c.execute('DELETE FROM sessions WHERE token=?',(authorization[7:],))
 return {'ok':True}
@app.get('/api/client/restaurants')
def restaurants(u=Depends(role('client'))): return query('SELECT id,name,address FROM restaurants WHERE status="Aprovado" ORDER BY name')
@app.get('/api/client/restaurants/{rid}/products')
def client_products(rid:int,u=Depends(role('client'))):
 with db() as c:
  r=c.execute('SELECT id FROM restaurants WHERE id=? AND status="Aprovado"',(rid,)).fetchone()
  if not r: raise HTTPException(404,'Restaurante não encontrado')
  return [dict(x) for x in c.execute('SELECT id,name,category,price,description,ingredients,prep_minutes FROM products WHERE restaurant_id=? AND available=1 ORDER BY category,name',(rid,))]
@app.post('/api/client/restaurants/{rid}/orders')
def order_create(rid:int,p:OrderIn,u=Depends(role('client'))):
 if not p.items: raise HTTPException(400,'Selecione produtos')
 with db() as c:
  c.execute('BEGIN IMMEDIATE')
  r=c.execute('SELECT id FROM restaurants WHERE id=? AND status="Aprovado"',(rid,)).fetchone()
  if not r: raise HTTPException(404,'Restaurante indisponível')
  total=0; parts=[]
  for item in p.items:
   prod=c.execute('SELECT id,name,price FROM products WHERE id=? AND restaurant_id=? AND available=1',(item.get('product_id'),rid)).fetchone()
   qty=int(item.get('quantity',0)); extras=str(item.get('extras','')); remove=str(item.get('remove',''))
   if not prod or qty<1 or qty>50: raise HTTPException(400,'Produto ou quantidade inválida')
   total+=prod['price']*qty; parts.append({'name':prod['name'],'quantity':qty,'unit_price':prod['price'],'extras':extras,'remove':remove})
  # Check and consume the exact recipe quantities atomically with order creation.
  requirements={}
  for part,item in zip(parts,p.items):
   recipe=c.execute('SELECT ps.stock_id,ps.quantity,s.name,s.quantity AS available FROM product_stock ps JOIN stock s ON s.id=ps.stock_id WHERE ps.product_id=? AND s.restaurant_id=?',(item.get('product_id'),rid)).fetchall()
   if not recipe: raise HTTPException(400,'O restaurante precisa configurar a ficha técnica/receita deste produto antes de aceitar pedidos')
   for ing in recipe:
    requirements[ing['stock_id']]=requirements.get(ing['stock_id'],0)+float(ing['quantity'])*int(item.get('quantity',0))
  for sid,needed in requirements.items():
   row=c.execute('SELECT name,quantity FROM stock WHERE id=? AND restaurant_id=?',(sid,rid)).fetchone()
   if not row or row['quantity']<needed: raise HTTPException(400,'Estoque insuficiente: '+(row['name'] if row else 'insumo'))
  cur=c.execute('INSERT INTO orders(restaurant_id,customer_id,customer,items_json,total,status,prep_minutes,created_at) VALUES(?,?,?,?,?,?,?,?)',(rid,u['id'],u['name'],__import__('json').dumps({'items':parts,'note':p.customer_note,'address':p.address,'payment':p.payment_method},ensure_ascii=False),total,'Aguardando',15,now()))
  oid=cur.lastrowid
  for sid,needed in requirements.items():
   c.execute('UPDATE stock SET quantity=quantity-? WHERE id=? AND restaurant_id=?',(needed,sid,rid))
   c.execute('INSERT INTO order_stock_items(order_id,stock_id,quantity) VALUES(?,?,?)',(oid,sid,needed))
   c.execute('INSERT INTO stock_movements(restaurant_id,stock_id,kind,quantity,note,created_at) VALUES(?,?,?,?,?,?)',(rid,sid,'Saída',needed,'Consumo automático do pedido #'+str(oid),now()))
  method=p.payment_method or 'A combinar'
  c.execute('INSERT INTO payments(restaurant_id,order_id,customer,amount,method,status,created_at) VALUES(?,?,?,?,?,?,?)',(rid,oid,u['name'],total,method,'Pendente',now()))
 return {'ok':True,'order_id':oid,'total':total,'stock_items_deducted':len(requirements)}
@app.get('/api/client/orders')
def my_orders(u=Depends(role('client'))): return query('SELECT o.id,o.restaurant_id,r.name AS restaurant_name,o.total,o.status,o.created_at,o.items_json FROM orders o JOIN restaurants r ON r.id=o.restaurant_id WHERE o.customer_id=? ORDER BY o.id DESC',(u['id'],))
# Platform support endpoints
@app.get('/api/support/restaurants')
def support_restaurants(u=Depends(role('support'))): return query('SELECT * FROM restaurants ORDER BY id DESC')
@app.patch('/api/support/restaurants/{rid}')
def support_status(rid:int,p:dict,u=Depends(role('support'))):
 status=p.get('status')
 if status not in ['Pendente','Aprovado','Suspenso']: raise HTTPException(400,'Status inválido')
 with db() as c:
  cur=c.execute('UPDATE restaurants SET status=? WHERE id=?',(status,rid))
  if not cur.rowcount: raise HTTPException(404,'Restaurante não encontrado')
  if status=='Suspenso':
   c.execute("UPDATE users SET status='Suspenso' WHERE restaurant_id=?",(rid,))
   c.execute('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE restaurant_id=?)',(rid,))
  elif status=='Aprovado':
   c.execute("UPDATE users SET status='Ativo' WHERE restaurant_id=?",(rid,))
 return {'ok':True}
@app.get('/api/support/users')
def support_users(u=Depends(role('support'))): return query('SELECT id,name,email,phone,role,restaurant_id,status,created_at FROM users ORDER BY id DESC')

# Support is the only role allowed to inspect and administer cross-account data.
@app.patch('/api/support/users/{uid}')
def support_user_update(uid:int,p:dict,u=Depends(role('support'))):
 status=p.get('status')
 if status not in ['Ativo','Suspenso']: raise HTTPException(400,'Status inválido')
 with db() as c:
  target=c.execute('SELECT role FROM users WHERE id=?',(uid,)).fetchone()
  if not target: raise HTTPException(404,'Conta não encontrada')
  if target['role']=='support': raise HTTPException(403,'A conta de suporte não pode ser alterada por este painel')
  c.execute('UPDATE users SET status=? WHERE id=?',(status,uid))
  c.execute('DELETE FROM sessions WHERE user_id=?',(uid,)) if status=='Suspenso' else None
 return {'ok':True}

@app.get('/api/support/orders')
def support_orders(u=Depends(role('support'))):
 return query('SELECT o.*,r.name AS restaurant_name FROM orders o JOIN restaurants r ON r.id=o.restaurant_id ORDER BY o.id DESC')

@app.get('/api/support/payments')
def support_payments(u=Depends(role('support'))):
 return query('SELECT p.*,r.name AS restaurant_name FROM payments p JOIN restaurants r ON r.id=p.restaurant_id ORDER BY p.id DESC')

@app.patch('/api/support/payments/{payment_id}')
def support_payment_update(payment_id:int,p:dict,u=Depends(role('support'))):
 status=p.get('status')
 if status not in ['Pendente','Pago','Reembolsado','Falhou']: raise HTTPException(400,'Status inválido')
 with db() as c:
  cur=c.execute('UPDATE payments SET status=? WHERE id=?',(status,payment_id))
  if not cur.rowcount: raise HTTPException(404,'Pagamento não encontrado')
 return {'ok':True}

@app.get('/api/support/overview')
def support_overview(u=Depends(role('support'))):
 with db() as c:
  return {
   'customers':c.execute("SELECT COUNT(*) FROM users WHERE role='client'").fetchone()[0],
   'restaurants':c.execute("SELECT COUNT(*) FROM restaurants").fetchone()[0],
   'pending_restaurants':c.execute("SELECT COUNT(*) FROM restaurants WHERE status='Pendente'").fetchone()[0],
   'orders':c.execute('SELECT COUNT(*) FROM orders').fetchone()[0],
   'payments_pending':c.execute("SELECT COUNT(*) FROM payments WHERE status='Pendente'").fetchone()[0],
   'paid_total':c.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE status='Pago'").fetchone()[0]
  }

# restaurant admin endpoints, all data scoped by authenticated restaurant id
@app.get('/api/restaurant/products')
def r_products(u=Depends(role('restaurant'))):
 r=tenant(u); return query('SELECT * FROM products WHERE restaurant_id=? ORDER BY id DESC',(r['id'],))
@app.post('/api/restaurant/products')
def r_product_create(p:ProductIn,u=Depends(role('restaurant'))):
 r=tenant(u)
 with db() as c:cur=c.execute('INSERT INTO products(restaurant_id,name,category,price,description,ingredients,prep_minutes,available) VALUES(?,?,?,?,?,?,?,?)',(r['id'],p.name,p.category,p.price,p.description,p.ingredients,p.prep_minutes,int(p.available)))
 return {'id':cur.lastrowid,'ok':True}
@app.put('/api/restaurant/products/{pid}')
def r_product_edit(pid:int,p:ProductIn,u=Depends(role('restaurant'))):
 r=tenant(u)
 with db() as c:cur=c.execute('UPDATE products SET name=?,category=?,price=?,description=?,ingredients=?,prep_minutes=?,available=? WHERE id=? AND restaurant_id=?',(p.name,p.category,p.price,p.description,p.ingredients,p.prep_minutes,int(p.available),pid,r['id']))
 if not cur.rowcount:raise HTTPException(404,'Produto não encontrado')
 return {'ok':True}
@app.delete('/api/restaurant/products/{pid}')
def r_product_delete(pid:int,u=Depends(role('restaurant'))):
 r=tenant(u)
 with db() as c:cur=c.execute('DELETE FROM products WHERE id=? AND restaurant_id=?',(pid,r['id']))
 if not cur.rowcount:raise HTTPException(404,'Produto não encontrado')
 return {'ok':True}


@app.post('/api/restaurant/stock')
def create_rest_stock(p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); name=str(p.get('name','')).strip(); qty=float(p.get('quantity',0)); minimum=float(p.get('minimum',0))
 if not name or qty<0 or minimum<0: raise HTTPException(400,'Nome e quantidades válidas são obrigatórios')
 with db() as c: cur=c.execute('INSERT INTO stock(restaurant_id,name,category,quantity,minimum,expiry) VALUES(?,?,?,?,?,?)',(r['id'],name,str(p.get('category','Geral')),qty,minimum,str(p.get('expiry',''))))
 return {'id':cur.lastrowid,'ok':True}

@app.put('/api/restaurant/stock/{sid}')
def update_rest_stock(sid:int,p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); name=str(p.get('name','')).strip(); qty=float(p.get('quantity',0)); minimum=float(p.get('minimum',0))
 if not name or qty<0 or minimum<0: raise HTTPException(400,'Dados de estoque inválidos')
 with db() as c:
  cur=c.execute('UPDATE stock SET name=?,category=?,quantity=?,minimum=?,expiry=? WHERE id=? AND restaurant_id=?',(name,str(p.get('category','Geral')),qty,minimum,str(p.get('expiry','')),sid,r['id']))
  if not cur.rowcount: raise HTTPException(404,'Insumo não encontrado')
 return {'ok':True}

@app.post('/api/restaurant/stock/movements')
def rest_stock_movement(p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); sid=int(p.get('stock_id',0)); kind=p.get('kind'); qty=float(p.get('quantity',0))
 if kind not in ['Entrada','Saída'] or qty<=0: raise HTTPException(400,'Movimentação inválida')
 with db() as c:
  row=c.execute('SELECT quantity FROM stock WHERE id=? AND restaurant_id=?',(sid,r['id'])).fetchone()
  if not row: raise HTTPException(404,'Insumo não encontrado')
  newqty=row['quantity']+qty if kind=='Entrada' else row['quantity']-qty
  if newqty<0: raise HTTPException(400,'Estoque insuficiente')
  c.execute('UPDATE stock SET quantity=? WHERE id=? AND restaurant_id=?',(newqty,sid,r['id']))
  c.execute('INSERT INTO stock_movements(restaurant_id,stock_id,kind,quantity,note,created_at) VALUES(?,?,?,?,?,?)',(r['id'],sid,kind,qty,str(p.get('note','')),now()))
 return {'ok':True,'quantity':newqty}

@app.get('/api/restaurant/employees')
def rest_employees(u=Depends(role('restaurant'))):
 r=tenant(u); return query('SELECT * FROM employees WHERE restaurant_id=? ORDER BY id DESC',(r['id'],))

@app.post('/api/restaurant/employees')
def create_rest_employee(p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); name=str(p.get('name','')).strip()
 if not name: raise HTTPException(400,'Nome obrigatório')
 with db() as c: cur=c.execute('INSERT INTO employees(restaurant_id,name,role,phone,shift,hire_date,status) VALUES(?,?,?,?,?,?,?)',(r['id'],name,str(p.get('role','Atendente')),str(p.get('phone','')),str(p.get('shift','Integral')),str(p.get('hire_date','')),'Ativo'))
 return {'id':cur.lastrowid,'ok':True}

@app.put('/api/restaurant/employees/{eid}')
def update_rest_employee(eid:int,p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); name=str(p.get('name','')).strip()
 if not name: raise HTTPException(400,'Nome obrigatório')
 with db() as c:
  cur=c.execute('UPDATE employees SET name=?,role=?,phone=?,shift=?,hire_date=?,status=? WHERE id=? AND restaurant_id=?',(name,str(p.get('role','Atendente')),str(p.get('phone','')),str(p.get('shift','Integral')),str(p.get('hire_date','')),str(p.get('status','Ativo')),eid,r['id']))
  if not cur.rowcount: raise HTTPException(404,'Funcionário não encontrado')
 return {'ok':True}

# Recipes connect each menu product to inventory quantities (per one product).
@app.get('/api/restaurant/stock')
def r_stock(u=Depends(role('restaurant'))):
 r=tenant(u)
 return query('SELECT * FROM stock WHERE restaurant_id=? ORDER BY name',(r['id'],))

@app.get('/api/restaurant/products/{pid}/recipe')
def get_recipe(pid:int,u=Depends(role('restaurant'))):
 r=tenant(u)
 with db() as c:
  exists=c.execute('SELECT id FROM products WHERE id=? AND restaurant_id=?',(pid,r['id'])).fetchone()
  if not exists: raise HTTPException(404,'Produto não encontrado')
  return [dict(x) for x in c.execute('SELECT ps.stock_id,ps.quantity,s.name FROM product_stock ps JOIN stock s ON s.id=ps.stock_id WHERE ps.product_id=? AND s.restaurant_id=?',(pid,r['id']))]

@app.put('/api/restaurant/products/{pid}/recipe')
def set_recipe(pid:int,p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); items=p.get('items',[])
 if not isinstance(items,list): raise HTTPException(400,'Receita inválida')
 with db() as c:
  if not c.execute('SELECT id FROM products WHERE id=? AND restaurant_id=?',(pid,r['id'])).fetchone(): raise HTTPException(404,'Produto não encontrado')
  normalized=[]
  for item in items:
   sid=int(item.get('stock_id',0)); qty=float(item.get('quantity',0))
   if qty<=0: raise HTTPException(400,'Quantidade da receita deve ser maior que zero')
   if not c.execute('SELECT id FROM stock WHERE id=? AND restaurant_id=?',(sid,r['id'])).fetchone(): raise HTTPException(400,'Insumo inválido para este restaurante')
   normalized.append((pid,sid,qty))
  c.execute('DELETE FROM product_stock WHERE product_id=?',(pid,))
  c.executemany('INSERT INTO product_stock(product_id,stock_id,quantity) VALUES(?,?,?)',normalized)
 return {'ok':True,'items':len(normalized)}

@app.get('/api/restaurant/payments')
def r_payments(u=Depends(role('restaurant'))):
 r=tenant(u); return query('SELECT * FROM payments WHERE restaurant_id=? ORDER BY id DESC',(r['id'],))

@app.patch('/api/restaurant/payments/{payment_id}')
def r_payment_status(payment_id:int,p:dict,u=Depends(role('restaurant'))):
 r=tenant(u); status=p.get('status')
 if status not in ['Pendente','Pago','Reembolsado','Falhou']: raise HTTPException(400,'Status inválido')
 with db() as c:
  cur=c.execute('UPDATE payments SET status=? WHERE id=? AND restaurant_id=?',(status,payment_id,r['id']))
  if not cur.rowcount: raise HTTPException(404,'Pagamento não encontrado')
 return {'ok':True}

@app.get('/api/restaurant/orders')
def r_orders(u=Depends(role('restaurant'))):
 r=tenant(u); return query('SELECT * FROM orders WHERE restaurant_id=? ORDER BY id DESC',(r['id'],))
@app.patch('/api/restaurant/orders/{oid}')
def r_order_status(oid:int,p:dict,u=Depends(role('restaurant'))):
 r=tenant(u);status=p.get('status')
 if status not in ['Aguardando','Em preparo','Pronto','Saiu para entrega','Concluído','Cancelado']:raise HTTPException(400,'Status inválido')
 with db() as c:
  order=c.execute('SELECT status FROM orders WHERE id=? AND restaurant_id=?',(oid,r['id'])).fetchone()
  if not order: raise HTTPException(404,'Pedido não encontrado')
  if status=='Cancelado' and order['status']!='Cancelado':
   consumed=c.execute('SELECT id,stock_id,quantity FROM order_stock_items WHERE order_id=? AND restored=0',(oid,)).fetchall()
   for item in consumed:
    c.execute('UPDATE stock SET quantity=quantity+? WHERE id=? AND restaurant_id=?',(item['quantity'],item['stock_id'],r['id']))
    c.execute('UPDATE order_stock_items SET restored=1 WHERE id=?',(item['id'],))
    c.execute('INSERT INTO stock_movements(restaurant_id,stock_id,kind,quantity,note,created_at) VALUES(?,?,?,?,?,?)',(r['id'],item['stock_id'],'Entrada',item['quantity'],'Estorno do pedido cancelado #'+str(oid),now()))
  cur=c.execute('UPDATE orders SET status=? WHERE id=? AND restaurant_id=?',(status,oid,r['id']))
 return {'ok':True}
@app.get('/api/restaurant/summary')
def r_summary(u=Depends(role('restaurant'))):
 r=tenant(u);return {'products':len(query('SELECT id FROM products WHERE restaurant_id=?',(r['id'],))),'orders':len(query('SELECT id FROM orders WHERE restaurant_id=?',(r['id'],)))}
app.mount('/',StaticFiles(directory=ROOT/'frontend',html=True),name='frontend')
