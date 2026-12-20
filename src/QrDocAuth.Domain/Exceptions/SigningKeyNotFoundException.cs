namespace QrDocAuth.Domain.Exceptions;

/// <summary>Ключ подписи с указанным идентификатором не найден.</summary>
public class SigningKeyNotFoundException : DomainException
{
    public SigningKeyNotFoundException(Guid id)
        : base($"Подпись организации {id} не найдена.") { }
}
