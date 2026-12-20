namespace QrDocAuth.Domain.Exceptions;

/// <summary>Базовое исключение для бизнес-нарушений.</summary>
public class DomainException : Exception
{
    public DomainException(string message) : base(message) { }
    public DomainException(string message, Exception inner) : base(message, inner) { }
}
