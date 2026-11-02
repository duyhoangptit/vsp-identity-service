-- Duyệt bốn mắt khi đổi policy: bản đề xuất là DRAFT, người thứ hai duyệt mới thành ACTIVE, hoặc bị từ chối (REJECTED).
-- base_version: bản ACTIVE lúc đề xuất (0 nếu chưa có); ACTIVE đã đổi thì không duyệt được bản đề xuất cũ.
ALTER TABLE identity.tenant_policy
    ADD COLUMN base_version        int,
    ADD COLUMN decided_by_user_id  uuid,
    ADD COLUMN decided_at          timestamptz;

ALTER TABLE identity.tenant_policy DROP CONSTRAINT ck_tenant_policy_status;
ALTER TABLE identity.tenant_policy ADD CONSTRAINT ck_tenant_policy_status
    CHECK (status IN ('DRAFT','ACTIVE','ARCHIVED','REJECTED'));

-- Người duyệt khác người đề xuất. Người đề xuất được tự rút (REJECTED). Dòng seed không có người đề xuất.
ALTER TABLE identity.tenant_policy ADD CONSTRAINT ck_tenant_policy_four_eyes CHECK (
    decided_by_user_id IS NULL OR created_by_user_id IS NULL OR status = 'REJECTED'
    OR decided_by_user_id <> created_by_user_id);

-- Mỗi tenant tối đa một bản chờ duyệt.
CREATE UNIQUE INDEX uq_tenant_policy_tenant_id_draft ON identity.tenant_policy (tenant_id) WHERE status = 'DRAFT';
