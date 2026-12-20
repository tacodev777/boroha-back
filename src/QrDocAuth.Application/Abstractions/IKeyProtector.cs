namespace QrDocAuth.Application.Abstractions;

/// <summary>Защита приватных ключей при хранении в базе данных.</summary>
public interface IKeyProtector
{
    /// <summary>Шифрует секрет мастер-ключом сервера.</summary>
    string Protect(string plain);

    /// <summary>Расшифровывает ранее защищённый секрет.</summary>
    string Unprotect(string protectedValue);
}
