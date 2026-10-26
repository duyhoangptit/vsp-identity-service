-- Phạm vi hạn chế của phiên (vd webview đối tác: booking:self). NULL = phiên đầy đủ của realm.
ALTER TABLE identity.auth_session ADD COLUMN scope varchar(255);
