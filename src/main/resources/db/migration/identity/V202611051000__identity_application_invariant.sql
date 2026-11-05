-- Bất biến "role chỉ chứa permission cùng application" (chống leo quyền: role ngoài identity không được mang
-- permission identity.*). Trigger trên role_permission (V202611041000) chỉ kiểm lúc gắn; migration này kiểm dữ liệu
-- hiện có và chặn đổi application_id của role/permission làm lệch cặp đã gắn.

DO $$
DECLARE
    v_mismatch int;
BEGIN
    SELECT count(*) INTO v_mismatch
    FROM identity.role_permission rp
    JOIN identity.role r ON r.id = rp.role_id
    JOIN identity.permission p ON p.id = rp.permission_id
    WHERE r.application_id IS DISTINCT FROM p.application_id;
    IF v_mismatch > 0 THEN
        RAISE EXCEPTION '% dòng role_permission nối role và permission khác application', v_mismatch
            USING ERRCODE = 'check_violation', CONSTRAINT = 'ck_role_permission_same_application';
    END IF;
END $$;

-- Đổi application của role: mọi permission đang gắn phải thuộc application mới.
CREATE FUNCTION identity.check_role_application_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.application_id IS DISTINCT FROM OLD.application_id AND EXISTS (
        SELECT 1 FROM identity.role_permission rp
        JOIN identity.permission p ON p.id = rp.permission_id
        WHERE rp.role_id = NEW.id AND p.application_id IS DISTINCT FROM NEW.application_id) THEN
        RAISE EXCEPTION 'Role % còn permission thuộc application khác', NEW.role_code
            USING ERRCODE = 'check_violation', CONSTRAINT = 'ck_role_permission_same_application';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tg_role_application_change
    BEFORE UPDATE OF application_id ON identity.role
    FOR EACH ROW EXECUTE FUNCTION identity.check_role_application_change();

-- Đổi application của permission: mọi role đang chứa nó phải thuộc application mới.
CREATE FUNCTION identity.check_permission_application_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.application_id IS DISTINCT FROM OLD.application_id AND EXISTS (
        SELECT 1 FROM identity.role_permission rp
        JOIN identity.role r ON r.id = rp.role_id
        WHERE rp.permission_id = NEW.id AND r.application_id IS DISTINCT FROM NEW.application_id) THEN
        RAISE EXCEPTION 'Permission % đang gắn với role thuộc application khác', NEW.permission_code
            USING ERRCODE = 'check_violation', CONSTRAINT = 'ck_role_permission_same_application';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tg_permission_application_change
    BEFORE UPDATE OF application_id ON identity.permission
    FOR EACH ROW EXECUTE FUNCTION identity.check_permission_application_change();
