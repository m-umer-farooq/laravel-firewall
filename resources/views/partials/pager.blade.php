@if ($paginator->hasPages())
    <div class="pagination-wrap">
        <span class="muted">Showing {{ $paginator->firstItem() }}–{{ $paginator->lastItem() }} of {{ $paginator->total() }}</span>
        <div class="actions">
            @if ($paginator->onFirstPage())
                <span class="btn btn-sm" aria-disabled="true" style="opacity:.5">Previous</span>
            @else
                <a class="btn btn-sm" href="{{ $paginator->previousPageUrl() }}" rel="prev">Previous</a>
            @endif
            <span class="muted">Page {{ $paginator->currentPage() }} of {{ $paginator->lastPage() }}</span>
            @if ($paginator->hasMorePages())
                <a class="btn btn-sm" href="{{ $paginator->nextPageUrl() }}" rel="next">Next</a>
            @else
                <span class="btn btn-sm" aria-disabled="true" style="opacity:.5">Next</span>
            @endif
        </div>
    </div>
@endif
