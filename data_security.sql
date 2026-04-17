-- criptare - decriptare --
CREATE OR REPLACE PROCEDURE criptare(sir IN VARCHAR2, cript_out OUT 
VARCHAR2) 
IS 
sir_raw RAW(100); 
cheie_raw RAW(100); 
mod_operare PLS_INTEGER; 
BEGIN 
sir_raw := UTL_I18N.STRING_TO_RAW(sir, 'AL32UTF8'); 
cheie_raw := UTL_I18N.STRING_TO_RAW('abcdefghijklmnopqrstuvwx', 'AL32UTF8'); 
mod_operare := DBMS_CRYPTO.ENCRYPT_3DES + DBMS_CRYPTO.PAD_PKCS5 + 
DBMS_CRYPTO.CHAIN_CBC; 
cript_out := RAWTOHEX(DBMS_CRYPTO.ENCRYPT(sir_raw, mod_operare, cheie_raw)); 
END;

ALTER TABLE cont ADD parola_cript VARCHAR2(200); 
DECLARE 
v_parola_criptata VARCHAR2(200); 
BEGIN 
FOR i IN (SELECT id_cont, parola FROM cont) LOOP 
criptare(i.parola, v_parola_criptata); 
UPDATE cont 
SET parola_cript = v_parola_criptata 
WHERE id_cont  = i.id_cont; 
END LOOP; 
COMMIT; 
END;

CREATE OR REPLACE PROCEDURE decriptare(sir_cript IN VARCHAR2, decript_out OUT 
VARCHAR2) 
IS 
sir_cript_raw RAW(32767); 
cheie_raw RAW(32767); 
mod_operare PLS_INTEGER; 
decrypted_raw RAW(32767); 
BEGIN 
sir_cript_raw := HEXTORAW(sir_cript); 
cheie_raw := UTL_I18N.STRING_TO_RAW('abcdefghijklmnopqrstuvwx', 'AL32UTF8'); 
mod_operare := DBMS_CRYPTO.ENCRYPT_3DES + DBMS_CRYPTO.PAD_PKCS5 + 
DBMS_CRYPTO.CHAIN_CBC; 
decrypted_raw := DBMS_CRYPTO.DECRYPT(sir_cript_raw, mod_operare, cheie_raw); 
decript_out := UTL_I18N.RAW_TO_CHAR(decrypted_raw, 'AL32UTF8'); 
END;

DECLARE 
decript VARCHAR2(200); 
BEGIN 
FOR i IN (SELECT nume, parola_cript FROM cont) LOOP 
decriptare(i.parola_cript, decript); 
dbms_output.put_line('Nume ' || i.nume || ': ' || 'Parola criptata: ' || i.parola_cript || 'Parola 
decriptata: ' || decript); 
END LOOP; 
END;

-- standard audit --

SELECT VALUE FROM v$parameter WHERE name='audit_trail';
ALTER SYSTEM SET audit_trail=db,EXTENDED SCOPE=SPFILE; 

AUDIT SELECT, INSERT,  
UPDATE,  
DELETE ON maria.articol; 


SELECT * FROM articol; 
INSERT INTO articol 
VALUES(secventa_articol.nextval, 'Oppenheimer', NULL, 'Universal Pictures'); 
UPDATE articol 
SET varsta_min_recomandata = 16 
WHERE nume = 'Oppenheimer'; 
SELECT username, action_name, obj_name, timestamp 
FROM dba_audit_trail 
ORDER BY timestamp DESC;

CREATE TABLE tab_audit_acces_varsta_min( 
id NUMBER(4) PRIMARY KEY, 
tabel VARCHAR2(30), 
id_cont VARCHAR2(20), 
cod_client VARCHAR2(5), 
id_articol VARCHAR2(50), 
varsta_client NUMBER(3), 
varsta_min_recomandata NUMBER(5), 
date_ DATE, 
user_ VARCHAR2(20), 
session_ VARCHAR2(20) 
); 
CREATE SEQUENCE secventa_audit_acces_varsta_min 
START WITH 1 
INCREMENT BY 1 
NOCYCLE 
NOCACHE; --creare trigger-i pentru inserare pe tabelele ACCESEAZA_FILM și ACCESEAZA_SERIAL 
CREATE OR REPLACE TRIGGER trg_audit_acces_film 
AFTER INSERT ON acceseaza_film 
FOR EACH ROW 
DECLARE 
v_varsta_client NUMBER; 
v_varsta_min_recomandata NUMBER; 
v_cod_client client.cod_client%TYPE; 
BEGIN 
SELECT c.cod_client, 
TRUNC(MONTHS_BETWEEN(SYSDATE, cl.data_nastere) / 12) 
INTO   v_cod_client, v_varsta_client 
FROM   cont c 
JOIN   client cl ON cl.cod_client = c.cod_client 
WHERE  c.id_cont = :NEW.id_cont; 
SELECT TO_NUMBER(varsta_min_recomandata) 
INTO   v_varsta_min_recomandata 
FROM   articol 
WHERE  id_articol = :NEW.id_articol 
AND    varsta_min_recomandata IS NOT NULL; 
IF v_varsta_client < v_varsta_min_recomandata THEN 
INSERT INTO tab_audit_acces_varsta_min 
VALUES ( 
secventa_audit_acces_varsta_min.NEXTVAL, 
'ACCESEAZA_FILM', 
:NEW.id_cont, 
v_cod_client, 
:NEW.id_articol, 
v_varsta_client, 
v_varsta_min_recomandata, 
SYSDATE, 
SYS_CONTEXT('USERENV', 'SESSION_USER'), 
SYS_CONTEXT('USERENV', 'SESSIONID') 
); 
END IF; 
END; 
CREATE OR REPLACE TRIGGER trg_audit_acces_serial 
AFTER INSERT ON acceseaza_serial 
FOR EACH ROW 
DECLARE 
v_varsta_client NUMBER; 
v_varsta_min_recomandata NUMBER; 
v_cod_client client.cod_client%TYPE; 
BEGIN 
SELECT c.cod_client, 
TRUNC(MONTHS_BETWEEN(SYSDATE, cl.data_nastere) / 12) 
INTO   v_cod_client, v_varsta_client 
FROM   cont c 
JOIN   client cl ON cl.cod_client = c.cod_client 
WHERE  c.id_cont = :NEW.id_cont; 
SELECT TO_NUMBER(varsta_min_recomandata) 
INTO   v_varsta_min_recomandata 
FROM   articol 
WHERE  id_articol = :NEW.id_articol 
AND    varsta_min_recomandata IS NOT NULL; 
IF v_varsta_client < v_varsta_min_recomandata THEN 
INSERT INTO tab_audit_acces_varsta_min 
VALUES ( 
secventa_audit_acces_varsta_min.NEXTVAL, 
'ACCESEAZA_FILM', 
:NEW.id_cont, 
v_cod_client, 
:NEW.id_articol, 
v_varsta_client, 
v_varsta_min_recomandata, 
SYSDATE, 
SYS_CONTEXT('USERENV', 'SESSION_USER'), 
SYS_CONTEXT('USERENV', 'SESSIONID') 
); 
END IF; 
END;


--inserare  --se inserează un client cu vârsta de de 14 ani 
INSERT INTO client 
VALUES('C010', 'Dan', 'Ion', TO_DATE('October 10 2011', 'Month dd, yyyy'), 
'danion@yahoo.com'); 
INSERT INTO cont(id_cont, cod_client, nume, parola) 
VALUES(secventa_cont.nextval,'C010', 'dan_ion', 'dan'); --se inserează accesări de articole cu vârste minime recomandate mai mari de 14 ani 
INSERT INTO acceseaza_serial  
VALUES(15, 10, 1, 1, secventa_acceseaza.nextval, TO_TIMESTAMP('January 6, 2026 10:30', 
'Month dd, yyyy hh24:mi'),  
TO_TIMESTAMP('January 6, 2026 11:30', 'Month dd, yyyy hh24:mi'),100, 0.2); 
INSERT INTO acceseaza_film  
VALUES(15, 10, secventa_acceseaza.nextval, TO_TIMESTAMP('January 7, 2026 9:30', 'Month 
dd, yyyy hh24:mi'),  
TO_TIMESTAMP('January 7, 2026 12:00', 'Month dd, yyyy hh24:mi'),80); --verificare date audit 
SELECT * FROM tab_audit_acces_varsta_min;

--creare procedura de alertare 
CREATE OR REPLACE PROCEDURE audit_alert (object_schema VARCHAR2,  
object_name VARCHAR2,  
policy_name VARCHAR2 )  
AS 
BEGIN 
dbms_output.put_line('Incercare modificare date personale client'); 
END; --creare politica 
BEGIN 
dbms_fga.ADD_POLICY(object_schema => 'maria', 
object_name => 'CLIENT', 
policy_name => 'policy_schimba_client', 
audit_column => 'EMAIL,NUME,PRENUME', 
enable => false, 
statement_types => 'UPDATE', 
handler_schema => 'SYS', 
handler_module => 'PROC_AUDIT_ALERT'); 
END;

--activare politica 
BEGIN 
dbms_fga.ENABLE_POLICY('maria', 'CLIENT', 'policy_schimba_client'); 
END; 
UPDATE client 
SET email = 'stelianB@hotmail.com' 
WHERE cod_client = 'C008'; 
UPDATE client 
SET nume = 'Delia-Ioana' 
WHERE cod_client = 'C005'; 
SELECT db_user, userhost, policy_name, TIMESTAMP, sql_text 
FROM dba_fga_audit_trail ORDER BY TIMESTAMP DESC; 

--dezactivare politica 
BEGIN 
dbms_fga.DISABLE_POLICY('maria', 'CLIENT', 'policy_schimba_client'); 
END;

-- setare container pentru creare useri 
ALTER SESSION SET CONTAINER = XEPDB1; 
CREATE USER movies_client1 IDENTIFIED BY passclient1; 
GRANT CREATE SESSION TO movies_client1; 
CREATE USER movies_client2 IDENTIFIED BY passclient2; 
GRANT CREATE SESSION TO movies_client2; 
CREATE USER movies_client3 IDENTIFIED BY passclient3; 
GRANT CREATE SESSION TO movies_client3; 
CREATE USER movies_editor1 IDENTIFIED BY passeditor1; 
GRANT CREATE SESSION TO movies_editor1; 
CREATE USER movies_editor2 IDENTIFIED BY passeditor2; 
GRANT CREATE SESSION TO movies_editor2; 
CREATE USER movies_admin IDENTIFIED BY passadmin; 
GRANT CREATE SESSION TO movies_admin; 
CREATE USER movies_guest1 IDENTIFIED BY passguest1; 
GRANT CREATE SESSION TO movies_guest1; 
Autentificare la nivelul sistemului de operare: 
CREATE USER "OPS$maria\LAPTOP-8TH0FJL9 " IDENTIFIED EXTERNALLY; 
GRANT CREATE SESSION TO "OPS$maria\LAPTOP-8TH0FJL9 "; 
GRANT CONNECT TO "OPS$maria\LAPTOP-8TH0FJL9"; 
SELECT username, account_status, authentication_type  
FROM dba_users 
WHERE username LIKE 'MOVIES%' 
OR username LIKE 'OPS%';

CREATE TABLE movies_audit_conn ( 
id_conn NUMBER PRIMARY KEY, 
user_ VARCHAR2(30), 
session_ NUMBER, 
auth_meth VARCHAR2(50), 
host_ VARCHAR2(50), 
login_time DATE, 
logout_time DATE 
); 
CREATE SEQUENCE movies_secv_conn; 
CREATE OR REPLACE TRIGGER movies_audit_after_logon 
AFTER LOGON ON DATABASE 
BEGIN 
IF SYS_CONTEXT('USERENV', 'SESSION_USER') LIKE 'MOVIES%' THEN 
INSERT INTO movies_audit_conn ( 
id_conn, user_, session_, auth_meth, host_, login_time, logout_time 
) 
VALUES (movies_secv_conn.NEXTVAL, SYS_CONTEXT('userenv', 'session_user'), 
SYS_CONTEXT('userenv', 'sessionid'), 
SYS_CONTEXT('userenv', 'authentication_method'), SYS_CONTEXT('userenv', 'host'), 
SYSDATE, NULL); 
COMMIT; 
END IF; 
END; 
CREATE OR REPLACE TRIGGER movies_audit_before_logoff 
BEFORE LOGOFF ON DATABASE 
BEGIN 
IF user LIKE 'MOVIES%' THEN 
UPDATE movies_audit_conn 
SET logout_time = sysdate 
WHERE user_ = user 
AND session_ = sys_context('userenv', 'sessionid'); 
COMMIT; 
END IF; 
END; 

SELECT t.*, TO_CHAR(login_time, 'DD/MM/YYYY HH24:MI:SS') timp_login, 
TO_CHAR(logout_time, 'DD/MM/YYYY HH24:MI:SS') timp_logout 
FROM movies_audit_conn t;

GRANT CREATE TABLE TO movies_admin; 
ALTER USER movies_admin QUOTA UNLIMITED ON USERS; 
ALTER USER movies_editor1 QUOTA 5M ON USERS; 
ALTER USER movies_editor2 QUOTA 1M ON USERS; 
ALTER USER movies_client1 QUOTA 1M ON USERS; 
ALTER USER movies_client2 QUOTA 1M ON USERS; 
ALTER USER movies_client3 QUOTA 1M ON USERS; 
ALTER USER movies_guest1 QUOTA 0M ON USERS;

SELECT * FROM dba_ts_quotas;

CREATE PROFILE movies_profile_guest LIMIT 
IDLE_TIME 5 
CONNECT_TIME 15; 
CREATE PROFILE movies_profile_client LIMIT 
SESSIONS_PER_USER 1 
IDLE_TIME 10 
FAILED_LOGIN_ATTEMPTS 5; 
ALTER USER movies_guest1 PROFILE movies_profile_guest; 
ALTER USER movies_client1 PROFILE movies_profile_client; 
ALTER USER movies_client2 PROFILE movies_profile_client; 
ALTER USER movies_client3 PROFILE movies_profile_client; 
SELECT username, profile 
FROM dba_users 
WHERE username LIKE 'MOVIES%';

SELECT * FROM dba_profiles 
WHERE profile LIKE 'MOVIES%' 
ORDER BY profile;

ALTER system SET resource_limit = TRUE;

CREATE OR REPLACE PROCEDURE movies_plan_consum 
AS 
BEGIN 
DBMS_RESOURCE_MANAGER.CREATE_PENDING_AREA(); 
DBMS_RESOURCE_MANAGER.CREATE_PLAN 
(PLAN => 'movies_plan1', 
COMMENT => 'Plan pentru aplicatia de filme.'); 
DBMS_RESOURCE_MANAGER.CREATE_CONSUMER_GROUP 
(CONSUMER_GROUP => 'management', COMMENT => 'Grupeaza sesiunile 
utilizatorilor care administreaza aplicatia'); 
DBMS_RESOURCE_MANAGER.CREATE_CONSUMER_GROUP 
(CONSUMER_GROUP => 'clienti', COMMENT => 'Grupeaza sesiunile clientilor'); --atribuire plan userilor 
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_admin', 'management'); 
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_editor1', 'management');   
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_editor2', 'management'); 
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_client1', 'clienti'); 
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_client2', 'clienti'); 
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_client3', 'clienti'); 
DBMS_RESOURCE_MANAGER.SET_CONSUMER_GROUP_MAPPING 
(DBMS_RESOURCE_MANAGER.ORACLE_USER, 'movies_guest1', 'clienti'); --creare directive 
DBMS_RESOURCE_MANAGER.CREATE_PLAN_DIRECTIVE 
(PLAN => 'movies_plan1', GROUP_OR_SUBPLAN => 'management', COMMENT => 
'Directiva pentru grupul management', MGMT_P1 => 30); 
DBMS_RESOURCE_MANAGER.CREATE_PLAN_DIRECTIVE 
(PLAN => 'movies_plan1', GROUP_OR_SUBPLAN => 'clienti', COMMENT => 
'Directiva pentru grupul clienti', MGMT_P1 => 70); 
DBMS_RESOURCE_MANAGER.VALIDATE_PENDING_AREA();  
DBMS_RESOURCE_MANAGER.SUBMIT_PENDING_AREA(); 
END;      

--conectat ca sysdba: --acordare privilegii 
GRANT CREATE TABLE TO movies_admin; 
GRANT CREATE SEQUENCE TO movies_admin; 
GRANT INSERT ANY TABLE TO movies_admin; --creare si inserare conectat ca movies_admin  --revocare 
REVOKE CREATE TABLE FROM movies_admin; 
REVOKE CREATE SEQUENCE FROM movies_admin; 

--Varianta 1 --conectat ca sysdba 
GRANT SELECT, INSERT, UPDATE ON movies_admin.articol TO movies_editor1, 
movies_editor2;

--Varianta 2 
CREATE OR REPLACE VIEW view_film  
AS SELECT * FROM movies_admin.film; 
GRANT SELECT, INSERT, UPDATE ON view_film TO movies_editor1, movies_editor2;


--Varianta 3 --conectat ca sysdba: 
CREATE ROLE edit_articole; 
GRANT SELECT, INSERT, UPDATE ON movies_admin.categorie TO edit_articole; 
GRANT SELECT, INSERT, UPDATE ON movies_admin.film TO edit_articole; 
GRANT SELECT, INSERT, UPDATE ON movies_admin.serial TO edit_articole; 
GRANT edit_articole TO movies_editor1, movies_editor2; 
SET ROLE edit_articole; 
SELECT * FROM session_roles;

--adaugare plati noi de catre movies_admin : 
INSERT INTO PLATESTE 
VALUES(2, 4, 'P16', 38, to_date('January 4, 2026', 'Month dd, yyyy'), to_date('June 4, 2026', 
'Month dd, yyyy')); 
INSERT INTO PLATESTE 
VALUES(2, 3, 'P17', 40, to_date('January 10, 2026', 'Month dd, yyyy'), to_date('July 20, 2026', 
'Month dd, yyyy')); --rulare ca sysdba: 
CREATE OR REPLACE VIEW view_abonamente AS 
SELECT tip, pret_lunar 
FROM movies_admin.abonament a 
JOIN movies_admin.plateste p 
ON p.nr_abonament  = a.nr_abonament 
WHERE p.data_expirare > sysdate; 
GRANT SELECT ON view_abonamente  TO movies_client1;


--creare context 
CREATE CONTEXT app_ctx USING proc_app_ctx; --creare procedura de stabilire context 
CREATE OR REPLACE PROCEDURE proc_app_ctx IS 
v_zi NUMBER(2); 
BEGIN 
v_zi := TO_NUMBER(TO_CHAR(sysdate, 'DD')); 
IF v_zi >= 20 THEN 
DBMS_SESSION.set_context('app_ctx', 'ZI_POTRIVITA', 'DA'); 
ELSE 
DBMS_SESSION.set_context('app_ctx', 'ZI_POTRIVITA', 'NU'); 
END IF; 
END; 
EXEC proc_app_ctx; 
--creare triggeri pentru stabilire restrictive 
CREATE OR REPLACE TRIGGER tr_after_logon 
AFTER LOGON ON DATABASE 
DECLARE 
v_user VARCHAR2(30) := LOWER(SYS_CONTEXT('USERENV','SESSION_USER')); 
BEGIN 
IF v_user IN ('movies_editor1', 'movies_editor2') THEN 
proc_app_ctx(); 
END IF; 
END; 
CREATE OR REPLACE TRIGGER trg_abonament_restrict 
BEFORE INSERT OR UPDATE ON movies_admin.abonament FOR EACH ROW 
DECLARE 
v_flag VARCHAR2(2); 
BEGIN 
v_flag := SYS_CONTEXT('APP_CTX','ZI_POTRIVITA'); 
IF LOWER(user) IN ('movies_editor1', 'movies_editor2') AND v_flag = 'NU' THEN 
RAISE_APPLICATION_ERROR(-20001, 'Nu puteti modifica ABONAMENT inainte de 
data de 20 a lunii.'); 
END IF; 
END; 
SELECT SYS_CONTEXT('APP_CTX','ZI_POTRIVITA') AS zi_potrivita 
FROM dual;

--ca movies_editor2 (rulat pe 24.01): 
UPDATE movies_admin.abonament 
SET facilitati = 'standard' 
WHERE nr_abonament = 1; 


CREATE OR REPLACE PROCEDURE proc_app_ctx IS 
v_zi NUMBER(2); 
BEGIN 
v_zi := TO_NUMBER(TO_CHAR(sysdate, 'DD')); 
IF v_zi >= 20 THEN 
DBMS_SESSION.set_context('app_ctx', 'ZI_POTRIVITA', 'NU'); 
ELSE 
DBMS_SESSION.set_context('app_ctx', 'ZI_POTRIVITA', 'DA'); 
END IF; 
END;




