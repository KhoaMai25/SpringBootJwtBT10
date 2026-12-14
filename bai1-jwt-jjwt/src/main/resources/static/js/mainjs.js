$(document).ready(function () {
    // Load profile via AJAX on /user/profile
    if ($('#profile').length > 0) {
        const token = localStorage.getItem('token');
        if (!token) {
            window.location.href = '/login';
            return;
        }
        $('#tokenBox').val(token);

        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: function (xhr) {
                xhr.setRequestHeader('Authorization', 'Bearer ' + token);
            },
            success: function (data) {
                $('#profile').text(data.fullName || data.email);
                $('#emailDisplay').text(data.email || '');
                if (data.images) {
                    $('#images').attr('src', data.images);
                }
            },
            error: function (xhr) {
                $('#feedback')
                    .removeClass('d-none alert-success')
                    .addClass('alert-danger')
                    .text('Phiên đăng nhập không hợp lệ hoặc đã hết hạn: ' + (xhr.responseText || xhr.status));
            }
        });
    }

    // Logout button
    $('#Logout').click(function () {
        localStorage.removeItem('token');
        window.location.href = '/login';
    });

    // Login button
    $('#Login').click(function () {
        const email = $('#email').val();
        const password = $('#password').val();
        const basicInfo = JSON.stringify({ email: email, password: password });

        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: basicInfo,
            success: function (data) {
                localStorage.setItem('token', data.token);
                window.location.href = '/user/profile';
            },
            error: function (xhr) {
                $('#feedback')
                    .removeClass('d-none alert-success')
                    .addClass('alert-danger')
                    .text('Đăng nhập thất bại! Kiểm tra lại email hoặc mật khẩu (' + xhr.status + ').');
            }
        });
    });
});
