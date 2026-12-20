namespace QrDocAuth.Domain.Exceptions;

/// <summary>Документ с указанным идентификатором не найден.</summary>
public class DocumentNotFoundException : DomainException
{
    public DocumentNotFoundException(Guid id)
        : base($"Документ с идентификатором {id} не найден.") { }
}
