using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Server.Files;
using Shared.Common;
using Shared.Files;

namespace Server.Controllers;

[ApiController]
[Authorize]
[Route("api/files")]
public sealed class FilesController : ControllerBase
{
    private const long MaxFileSize = 100L * 1024 * 1024;

    private readonly IFileService _fileService;

    public FilesController(IFileService fileService)
    {
        _fileService = fileService;
    }

    [HttpPost]
    [Consumes("application/octet-stream")]
    [RequestSizeLimit(MaxFileSize)]
    public async Task<ActionResult<FileMetadata>> Upload(
        [FromQuery] string? fileName,
        [FromQuery] string? virtualPath,
        CancellationToken cancellationToken)
    {
        if (!TryGetUserId(out var userId))
            return Unauthorized();

        if (string.IsNullOrWhiteSpace(fileName))
            return BadRequest(new ErrorResponse("File name is required."));

        if (string.IsNullOrWhiteSpace(Request.ContentType))
            return StatusCode(StatusCodes.Status415UnsupportedMediaType);

        if (Request.ContentLength > MaxFileSize)
        {
            return StatusCode(
                StatusCodes.Status413PayloadTooLarge,
                new ErrorResponse("File is too large."));
        }

        try
        {
            var metadata = await _fileService.UploadAsync(
                userId,
                fileName,
                virtualPath,
                Request.Body,
                cancellationToken);

            return CreatedAtAction(
                nameof(Download),
                new { fileId = metadata.Id },
                metadata);
        }
        catch (ArgumentException)
        {
            return BadRequest(
                new ErrorResponse("Invalid file name, path or content."));
        }
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<FileMetadata>>> GetFiles(
        CancellationToken cancellationToken)
    {
        if (!TryGetUserId(out var userId))
            return Unauthorized();

        var files = await _fileService.GetFilesAsync(
            userId,
            cancellationToken);

        return Ok(files);
    }

    [HttpGet("{fileId:guid}")]
    public async Task<IActionResult> Download(
        Guid fileId,
        CancellationToken cancellationToken)
    {
        if (!TryGetUserId(out var userId))
            return Unauthorized();

        var result = await _fileService.DownloadAsync(
            userId,
            fileId,
            cancellationToken);

        if (result is null)
            return NotFound(new ErrorResponse("File not found."));

        Response.Headers.CacheControl = "no-store";

        return File(
            result.Content,
            "application/octet-stream",
            $"{fileId:D}.enc");
    }

    [HttpDelete("{fileId:guid}")]
    public async Task<IActionResult> Delete(
        Guid fileId,
        CancellationToken cancellationToken)
    {
        if (!TryGetUserId(out var userId))
            return Unauthorized();

        var deleted = await _fileService.DeleteAsync(
            userId,
            fileId,
            cancellationToken);

        if (!deleted)
            return NotFound(new ErrorResponse("File not found."));

        return NoContent();
    }

    private bool TryGetUserId(out Guid userId)
    {
        return Guid.TryParse(
            User.FindFirstValue(ClaimTypes.NameIdentifier),
            out userId)
            && userId != Guid.Empty;
    }
}