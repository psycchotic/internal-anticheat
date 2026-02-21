#include "SafeFunctions.h"

HMODULE ac::SafeLoadLibrary(LPCWSTR str)
{
	return LoadLibraryEx(str, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
}
