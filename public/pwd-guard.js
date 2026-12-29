// 首次登录 / 密码被重置后的强制改密守卫：
// 只要 /api/me 返回 mustChangePassword=true，就弹出不可关闭的改密窗口，
// 修改成功前服务端也会拒绝其它业务接口（code=MUST_CHANGE_PASSWORD）。
(function () {
    if (window.__pwdGuardLoaded) return;
    window.__pwdGuardLoaded = true;

    function el(tag, attrs, text) {
        const e = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(k => { if (k === 'style') e.style.cssText = attrs[k]; else e.setAttribute(k, attrs[k]); });
        if (text !== undefined && text !== null) e.textContent = text;
        return e;
    }

    function showGuard() {
        if (document.getElementById('pwdGuardMask')) return;
        const mask = el('div', { id: 'pwdGuardMask', style: 'position:fixed;inset:0;z-index:2147483000;background:rgba(8,10,20,.78);-webkit-backdrop-filter:blur(5px);backdrop-filter:blur(5px);display:flex;align-items:center;justify-content:center;padding:16px;font-family:-apple-system,"Microsoft YaHei",sans-serif;' });
        const box = el('div', { style: 'width:100%;max-width:420px;background:#1b1130;border:1px solid rgba(255,255,255,.18);border-radius:16px;padding:22px 20px;color:#e2e8f0;box-shadow:0 24px 60px rgba(0,0,0,.6);' });
        box.appendChild(el('h3', { style: 'font-size:18px;margin:0 0 8px;color:#fff;' }, '🔒 请先修改密码'));
        box.appendChild(el('p', { style: 'font-size:13px;line-height:1.7;color:#94a3b8;margin:0 0 16px;' }, '首次登录或密码已被重置，必须先设置新密码才能继续使用系统（新密码至少 6 位）。'));

        function field(labelText, id, placeholder) {
            const wrap = el('div', { style: 'margin-bottom:12px;' });
            wrap.appendChild(el('label', { for: id, style: 'display:block;font-size:13px;color:#cbd5e1;margin-bottom:6px;' }, labelText));
            const inp = el('input', { id: id, type: 'password', autocomplete: 'off', placeholder: placeholder || '', style: 'width:100%;box-sizing:border-box;padding:11px 12px;border:1px solid rgba(255,255,255,.22);border-radius:9px;background:rgba(0,0,0,.35);color:#fff;font-size:16px;outline:none;' });
            wrap.appendChild(inp);
            box.appendChild(wrap);
            return inp;
        }
        field('原密码', 'pgOld', '当前使用的密码');
        field('新密码（至少 6 位）', 'pgNew', '设置新密码');
        field('确认新密码', 'pgConfirm', '再输入一次新密码');

        const msg = el('div', { id: 'pgMsg', style: 'font-size:13px;color:#fca5a5;min-height:20px;margin-bottom:6px;' });
        box.appendChild(msg);

        const btn = el('button', { id: 'pgSubmit', type: 'button', style: 'width:100%;padding:12px;border:none;border-radius:10px;background:#3b82f6;color:#fff;font-size:15px;font-weight:600;cursor:pointer;' }, '修改密码并继续');
        box.appendChild(btn);
        box.appendChild(el('div', { style: 'font-size:12px;color:#64748b;margin-top:12px;line-height:1.6;text-align:center;' }, '为了账号安全，本次修改完成后才能正常使用系统。'));

        mask.appendChild(box);
        document.body.appendChild(mask);
        document.body.style.overflow = 'hidden';

        const oldInp = document.getElementById('pgOld');
        const newInp = document.getElementById('pgNew');
        const cfmInp = document.getElementById('pgConfirm');
        const showErr = (t) => { msg.innerText = t || ''; };

        async function submit() {
            const oldPwd = oldInp.value;
            const newPwd = newInp.value;
            const cfmPwd = cfmInp.value;
            if (!oldPwd || !newPwd || !cfmPwd) return showErr('请填写原密码、新密码和确认密码');
            if (newPwd.length < 6) return showErr('新密码至少 6 位');
            if (newPwd !== cfmPwd) return showErr('两次输入的新密码不一致');
            if (newPwd === oldPwd) return showErr('新密码不能与原密码相同');
            showErr('');
            btn.disabled = true; btn.innerText = '提交中...';
            try {
                const res = await fetch('/api/change-password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ oldPassword: oldPwd, newPassword: newPwd })
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) {
                    showErr(data.message || '修改失败，请重试');
                    btn.disabled = false; btn.innerText = '修改密码并继续';
                    return;
                }
                msg.style.color = '#34d399';
                msg.innerText = '密码修改成功，正在进入系统...';
                setTimeout(() => { window.location.reload(); }, 500);
            } catch (e) {
                showErr('网络异常，请重试');
                btn.disabled = false; btn.innerText = '修改密码并继续';
            }
        }
        btn.addEventListener('click', submit);
        [oldInp, newInp, cfmInp].forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); submit(); } }));
        setTimeout(() => { try { oldInp.focus(); } catch (e) {} }, 50);
    }

    async function check() {
        try {
            const res = await fetch('/api/me?t=' + Date.now(), { credentials: 'same-origin' });
            if (!res.ok) return;
            const data = await res.json().catch(() => null);
            if (!data || !data.user) return;
            // 管理员切换测试身份时不强制改密，避免测试账号被卡住
            if (data.impersonating && data.impersonating.byAdmin) return;
            if (data.user.mustChangePassword === true) showGuard();
        } catch (e) {}
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', check);
    else check();
})();
