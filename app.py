import os
from flask import Flask, request, session, jsonify, render_template
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
app=Flask(__name__)
app.config.update(SECRET_KEY=os.environ['SECRET_KEY'],SQLALCHEMY_DATABASE_URI=os.getenv('DATABASE_URL','sqlite:///chat.db').replace('postgres://','postgresql+psycopg://',1).replace('postgresql://','postgresql+psycopg://',1),SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=os.getenv('RENDER')=='true',SESSION_COOKIE_SAMESITE='Strict',MAX_CONTENT_LENGTH=12000000)
db=SQLAlchemy(app)
class User(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 name=db.Column(db.String(40),unique=True,nullable=False)
 password=db.Column(db.String(256),nullable=False)
 key=db.Column(db.Text,nullable=False)
class Message(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 sender=db.Column(db.Integer,nullable=False)
 recipient=db.Column(db.Integer,nullable=False)
 body=db.Column(db.Text,nullable=False)
class KeyBackup(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 envelope=db.Column(db.Text,nullable=False)
with app.app_context(): db.create_all()
def valid_backup(v):
 return isinstance(v,str) and 20<len(v)<10000
@app.post('/api/key-backup')
def backup():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 if not u:return jsonify(error='Login required'),401
 d=request.get_json()
 if not check_password_hash(u.password,d.get('password','')):return jsonify(error='Invalid password'),403
 if not valid_backup(d.get('backup')):return jsonify(error='Invalid backup'),400
 if db.session.get(KeyBackup,u.id):return jsonify(error='Backup already exists; sign in again'),409
 db.session.add(KeyBackup(uid=u.id,envelope=d['backup']));db.session.commit();return jsonify(ok=True)
@app.get('/')
def home(): return render_template('index.html')
@app.post('/api/auth')
def auth():
 d=request.get_json(); name=str(d.get('name','')).strip().lower(); pw=d.get('password','')
 if not name or len(name)>40 or len(pw)<10 or len(pw)>200:return jsonify(error='Username required; password must be 10–200 characters'),400
 u=User.query.filter_by(name=name).first()
 if d.get('register'):
  if u:return jsonify(error='Username taken'),409
  u=User(name=name,password=generate_password_hash(pw),key=d['key']);db.session.add(u);db.session.commit()
 elif not u or not check_password_hash(u.password,pw):return jsonify(error='Invalid login'),401
 session.clear();session['uid']=u.id;b=db.session.get(KeyBackup,u.id);return jsonify(id=u.id,name=u.name,key=u.key,backup=b.envelope if b else None)
@app.post('/api/logout')
def logout():session.clear();return jsonify(ok=True)
@app.get('/api/users')
def users():
 if not session.get('uid'):return jsonify(error='Login required'),401
 return jsonify([dict(id=u.id,name=u.name,key=u.key) for u in User.query.filter(User.id!=session['uid']).all()])
@app.route('/api/chat/<int:peer>',methods=['GET','POST'])
def chat(peer):
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if not db.session.get(User,peer):return jsonify(error='Unknown contact'),404
 if request.method=='POST':
  body=request.get_json().get('body');
  if not isinstance(body,str) or len(body)>11000000:return jsonify(error='Invalid message'),400
  db.session.add(Message(sender=uid,recipient=peer,body=body));db.session.commit();return jsonify(ok=True)
 rows=Message.query.filter(db.or_(db.and_(Message.sender==uid,Message.recipient==peer),db.and_(Message.sender==peer,Message.recipient==uid))).order_by(Message.id.desc()).limit(200).all()
 return jsonify([dict(id=m.id,sender=m.sender,body=m.body) for m in reversed(rows)])

@app.post('/api/account')
def account():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 if not u:return jsonify(error='Login required'),401
 d=request.get_json(); old=d.get('current',''); name=str(d.get('name','')).strip().lower(); pw=d.get('password','')
 if not check_password_hash(u.password,old):return jsonify(error='Incorrect current password'),403
 if not name or len(name)>40 or (pw and not 10<=len(pw)<=200):return jsonify(error='Invalid username or password'),400
 other=User.query.filter_by(name=name).first()
 if other and other.id!=u.id:return jsonify(error='Username taken'),409
 u.name=name
 if pw:
  if not valid_backup(d.get('backup')):return jsonify(error='Encrypted backup required'),400
  b=db.session.get(KeyBackup,u.id)
  if b:b.envelope=d['backup']
  else:db.session.add(KeyBackup(uid=u.id,envelope=d['backup']))
  u.password=generate_password_hash(pw)
 try:db.session.commit()
 except Exception:
  db.session.rollback();return jsonify(error='Account update failed'),409
 return jsonify(name=u.name)
