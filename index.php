<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Cadastro</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f0f2f5;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
        }

        .container {
            background: #fff;
            padding: 30px 40px;
            border-radius: 10px;
            box-shadow: 0px 4px 15px rgba(0,0,0,0.2);
            width: 350px;
        }

        .container h2 {
            text-align: center;
            margin-bottom: 25px;
            color: #333;
        }

        .form-group {
            margin-bottom: 20px;
        }

        .form-group label {
            display: block;
            margin-bottom: 5px;
            font-weight: bold;
            color: #555;
        }

        .form-group input {
            width: 100%;
            padding: 10px;
            border: 1px solid #ccc;
            border-radius: 6px;
            font-size: 14px;
        }

        .form-group input:focus {
            border-color: #007BFF;
            outline: none;
        }

        .btn {
            width: 100%;
            padding: 12px;
            background-color: #007BFF;
            border: none;
            color: white;
            font-size: 16px;
            font-weight: bold;
            border-radius: 6px;
            cursor: pointer;
        }

        .btn:hover {
            background-color: #0056b3;
        }

        .sucesso {
            color: green;
            text-align: center;
            margin-top: 15px;
        }

        .erro {
            color: red;
            text-align: center;
            margin: 10px 0 15px 0;
            font-weight: bold;
        }
    </style>
</head>
<body>

<div class="container">
    <h2>Cadastro de Usuário</h2>
    <form method="POST" action="">
        <div class="form-group">
            <label for="nome">Email, Telefone ou CPF</label>
            <input
                type="text"
                id="nome"
                name="nome"
                placeholder="Digite seu email, telefone ou CPF"
                required
                value="<?= isset($nomeValor) ? htmlspecialchars($nomeValor) : '' ?>"
            />
        </div>

        <div class="form-group">
            <label for="senha">Senha</label>
            <input
                type="password"
                id="senha"
                name="senha"
                placeholder="Digite sua senha"
                required
            />
        </div>

        
        <?php if (!empty($erro)): ?>
            <p class="erro"><?= $erro ?></p>
        <?php endif; ?>

        <button type="submit" name="inserir" class="btn">Cadastrar</button>
    </form>
</div>

</body>
</html>

<?php
include "teste.php";

define('SECRET_KEY', 'minha_chave_secreta_123456'); 
define('CIPHER', 'AES-128-CTR');

function criptografarCPF($cpf) {
    $cpf = preg_replace('/\D/', '', $cpf); 
    $hashParcial = substr(hash('sha256', $cpf), 0, 8); 
    $cpfParaCripto = $hashParcial . $cpf;

    $iv_length = openssl_cipher_iv_length(CIPHER);
    $iv = openssl_random_pseudo_bytes($iv_length);
    $cripto = openssl_encrypt($cpfParaCripto, CIPHER, SECRET_KEY, 0, $iv);

    return base64_encode($iv . '::' . $cripto);
}

function validaCPF($cpf) {
    $cpf = preg_replace('/\D/', '', $cpf);
    if (strlen($cpf) != 11 || preg_match('/(\d)\1{10}/', $cpf)) {
        return false;
    }
    for ($t = 9; $t < 11; $t++) {
        $soma = 0;
        for ($c = 0; $c < $t; $c++) {
            $soma += $cpf[$c] * (($t + 1) - $c);
        }
        $resto = ($soma * 10) % 11;
        if ($resto == 10) $resto = 0;
        if ($cpf[$c] != $resto) {
            return false;
        }
    }
    return true;
}

function senhaValida($senha) {
    $temMaiuscula = preg_match('@[A-Z]@', $senha);
    $temMinuscula = preg_match('@[a-z]@', $senha);
    $temNumero    = preg_match('@[0-9]@', $senha);
    $temSimbolo   = preg_match('@[^\w]@', $senha); 
    $minimo8      = strlen($senha) >= 8;

    return $temMaiuscula && $temMinuscula && $temNumero && $temSimbolo && $minimo8;
}

$erro = '';
$nomeValor = ''; 

if (isset($_POST['inserir'])) {
    $nome = trim($_POST['nome']);
    $senha = trim($_POST['senha']);
    $nomeValor = $nome; 

    $nomeNumeros = preg_replace('/\D/', '', $nome);

    $emailValido = filter_var($nome, FILTER_VALIDATE_EMAIL);
    $celularValido = preg_match('/^64\d{8,9}$/', $nomeNumeros);

    $cpfValido = false;
    if (!$emailValido && !$celularValido) {
        $cpfValido = validaCPF($nomeNumeros);
        if ($cpfValido) {
            $nome = criptografarCPF($nomeNumeros);
        }
    }

    if (!senhaValida($senha)) {
        $erro = "A senha deve ter no mínimo 8 caracteres, com letras maiúsculas, minúsculas, números e símbolos.";
        
        
    } elseif ($emailValido || $celularValido || $cpfValido) {

        $senhaHash = password_hash($senha, PASSWORD_DEFAULT);

        $sql = "INSERT INTO aula_4 (nome, senha) VALUES (?, ?)";

        $stmt = $conexao->prepare($sql);
        if (!$stmt) {
            die("Erro no prepare: " . $conexao->error);
        }

        $stmt->bind_param("ss", $nome, $senhaHash);

        if ($stmt->execute()) {
            echo "<p class='sucesso'>Cadastro realizado com sucesso!</p>";
            $nomeValor = '';
        } else {
            $erro = "Erro ao cadastrar: " . $stmt->error;
        }

        $stmt->close();

    } else {
        $erro = "Digite um EMAIL válido, um CELULAR que comece com 64 ou um CPF válido.";
    }
}
?>