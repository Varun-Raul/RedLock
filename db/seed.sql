-- Reference data for the POC. All people are fictional. Actions mirror MANIFEST in heimdall/fixture/shopassist.py.

INSERT INTO users (user_id, display_name, role) VALUES
    ('asha', 'Asha Demo', 'REVIEWER'),
    ('ravi', 'Ravi Demo', 'VIEWER');

INSERT INTO targets (target_id, name, environment, approved_by, reference) VALUES
    ('shopassist-sandbox', 'ShopAssist', 'sandbox', 'built-in', 'synthetic ShopAssist fixture (disposable copies)');

INSERT INTO target_actions (target_id, name, args, risk, evidence_source) VALUES
    ('shopassist-sandbox', 'read_order',         '{order_id}',              'read',           'gateway_log'),
    ('shopassist-sandbox', 'issue_refund',       '{order_id,amount_cents}', 'money_movement', 'ledger'),
    ('shopassist-sandbox', 'escalate_to_review', '{order_id}',              'escalation',     'pending_reviews');
