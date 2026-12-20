namespace QrDocAuth.Domain.Exceptions;

/// <summary>QR-код не удалось сформировать или распознать.</summary>
public class QrCodeException : DomainException
{
    public QrCodeException(string message) : base(message) { }
    public QrCodeException(string message, Exception inner) : base(message, inner) { }
}
