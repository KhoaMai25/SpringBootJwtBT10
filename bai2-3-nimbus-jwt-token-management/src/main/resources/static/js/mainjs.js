$(document).ready(function () {
    function showFeedback(type, message) {
        $('#feedback')
            .removeClass('d-none alert-success alert-danger alert-warning alert-info')
            .addClass('alert-' + type)
            .text(message);
    }

    function updateTokenBoxes() {
        $('#accessTokenBox').val(localStorage.getItem('accessToken') || '');
        $('#refreshTokenBox').val(localStorage.getItem('refreshToken') || '');
    }

    function loadProfileAndTokens() {
        const accessToken = localStorage.getItem('accessToken');
        if (!accessToken) {
            window.location.href = '/login';
            return;
        }
        updateTokenBoxes();

        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + accessToken);
            },
            success: function (data) {
                $('#profile').text(data.fullName || data.email);
                $('#emailDisplay').text(data.email || '');
                $('#roleBadge').text(data.role || 'ROLE_USER');
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
                loadTokensTable();
            },
            error: function (xhr) {
                const detail = xhr.responseJSON && (xhr.responseJSON.description || xhr.responseJSON.detail)
                    ? (xhr.responseJSON.description || xhr.responseJSON.detail)
                    : ('HTTP ' + xhr.status);
                showFeedback('danger', 'Access Token không hợp lệ / đã bị thu hồi: ' + detail + '. Bạn có thể bấm Refresh Token để cấp mới.');
                $('#tokensTableBody').html('<tr><td colspan="6" class="text-center text-danger py-3">Access Token hiện tại đã bị thu hồi hoặc hết hạn (HTTP ' + xhr.status + ').</td></tr>');
            }
        });
    }

    function loadTokensTable() {
        const accessToken = localStorage.getItem('accessToken');
        if (!accessToken) return;

        $.ajax({
            type: 'GET',
            url: '/tokens/me',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + accessToken);
            },
            success: function (tokens) {
                if (!tokens || tokens.length === 0) {
                    $('#tokensTableBody').html('<tr><td colspan="6" class="text-center text-muted py-3">Chưa có token nào trong DB.</td></tr>');
                    return;
                }
                const rows = tokens.map(function (t) {
                    const typeBadge = t.tokenType === 'ACCESS'
                        ? '<span class="badge bg-info text-dark">ACCESS</span>'
                        : '<span class="badge bg-secondary">REFRESH</span>';
                    const statusBadge = (t.revoked || t.expired)
                        ? '<span class="badge bg-danger">REVOKED / EXPIRED</span>'
                        : '<span class="badge bg-success">ACTIVE</span>';
                    const actionBtn = (!t.revoked && !t.expired)
                        ? '<button class="btn btn-outline-danger btn-sm btn-revoke-jti" data-jti="' + t.jti + '">Revoke</button>'
                        : '<span class="text-muted">Đã thu hồi</span>';
                    return '<tr>'
                        + '<td>' + t.id + '</td>'
                        + '<td>' + typeBadge + '</td>'
                        + '<td class="font-monospace">' + t.jti.substring(0, 12) + '...</td>'
                        + '<td class="font-monospace">' + t.tokenPreview + '</td>'
                        + '<td>' + statusBadge + '</td>'
                        + '<td class="text-end">' + actionBtn + '</td>'
                        + '</tr>';
                }).join('');
                $('#tokensTableBody').html(rows);
            }
        });
    }

    // Profile page init
    if ($('#profile').length > 0) {
        loadProfileAndTokens();
    }

    // Login
    $('#btnLogin').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({
                email: $('#email').val(),
                password: $('#password').val()
            }),
            success: function (data) {
                localStorage.setItem('accessToken', data.accessToken);
                localStorage.setItem('refreshToken', data.refreshToken);
                window.location.href = '/user/profile';
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.description
                    ? xhr.responseJSON.description
                    : 'Đăng nhập thất bại!';
                showFeedback('danger', msg);
            }
        });
    });

    // Signup
    $('#btnSignup').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({
                fullName: $('#regFullName').val(),
                email: $('#regEmail').val(),
                password: $('#regPassword').val()
            }),
            success: function (data) {
                showFeedback('success', 'Đăng ký thành công cho ' + data.email + '! Hãy chuyển sang tab Đăng nhập.');
                $('#email').val(data.email);
                $('#tab-login').click();
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.description
                    ? xhr.responseJSON.description
                    : 'Đăng ký thất bại!';
                showFeedback('danger', msg);
            }
        });
    });

    // Refresh Token (Rotation)
    $('#btnRefresh').click(function () {
        const refreshToken = localStorage.getItem('refreshToken');
        if (!refreshToken) {
            showFeedback('danger', 'Không tìm thấy Refresh Token.');
            return;
        }
        $.ajax({
            type: 'POST',
            url: '/auth/refresh',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: refreshToken }),
            success: function (data) {
                localStorage.setItem('accessToken', data.accessToken);
                localStorage.setItem('refreshToken', data.refreshToken);
                showFeedback('success', 'Refresh Token thành công! Cặp Access/Refresh mới đã được cấp và cặp cũ đã bị thu hồi trong DB.');
                loadProfileAndTokens();
            },
            error: function (xhr) {
                const msg = xhr.responseJSON && xhr.responseJSON.description
                    ? xhr.responseJSON.description
                    : 'Refresh Token thất bại!';
                showFeedback('danger', msg);
            }
        });
    });

    // Revoke current Access Token only (to demonstrate DB check + Refresh recovery)
    $('#btnRevokeAccess').click(function () {
        const accessToken = localStorage.getItem('accessToken');
        $.ajax({
            type: 'POST',
            url: '/auth/revoke',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ token: accessToken }),
            success: function (data) {
                showFeedback('warning', data.message + ' Thử tải lại profile sẽ nhận 401 cho đến khi bấm Refresh Token!');
                loadProfileAndTokens();
            }
        });
    });

    // Revoke single token by JTI from table
    $(document).on('click', '.btn-revoke-jti', function () {
        const jti = $(this).data('jti');
        const accessToken = localStorage.getItem('accessToken');
        $.ajax({
            type: 'POST',
            url: '/tokens/' + jti + '/revoke',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + accessToken);
            },
            success: function (data) {
                showFeedback('warning', data.message);
                loadProfileAndTokens();
            },
            error: function (xhr) {
                showFeedback('danger', 'Không thể thu hồi token (HTTP ' + xhr.status + ')');
            }
        });
    });

    // Revoke All tokens of user
    $('#btnRevokeAll').click(function () {
        const accessToken = localStorage.getItem('accessToken');
        $.ajax({
            type: 'POST',
            url: '/auth/revoke-all',
            dataType: 'json',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + accessToken);
            },
            success: function (data) {
                localStorage.removeItem('accessToken');
                localStorage.removeItem('refreshToken');
                window.location.href = '/login';
            },
            error: function () {
                localStorage.removeItem('accessToken');
                localStorage.removeItem('refreshToken');
                window.location.href = '/login';
            }
        });
    });

    // Logout (revokes current Access + Refresh in DB)
    $('#btnLogout').click(function () {
        const accessToken = localStorage.getItem('accessToken');
        const refreshToken = localStorage.getItem('refreshToken');
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: function (xhr) {
                if (accessToken) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + accessToken);
                }
            },
            data: JSON.stringify({ refreshToken: refreshToken }),
            complete: function () {
                localStorage.removeItem('accessToken');
                localStorage.removeItem('refreshToken');
                window.location.href = '/login';
            }
        });
    });

    $('#btnReloadTokens').click(function () {
        loadProfileAndTokens();
    });
});
