#include <Windows.h>
#include <iostream>
#include "consoleColors.h"

int main() {
	MessageBoxA(NULL, "im here for debug reasons", "close me!", MB_OK);
	LOG_INFO("reading dos header...");
	BYTE* imageBase = (BYTE*)GetModuleHandleA(NULL);
	PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)imageBase;

	if (dosHeader->e_magic != 0x5A4D) {
		LOG_ERR("e_magic is not valid!");
		exit(1);
	}

	LOG_OK("e_magic is valid!");

	//actually do smth with le dos header

	LOG_INFO("reading nt header...");

	PIMAGE_NT_HEADERS ntHeader = (PIMAGE_NT_HEADERS)(imageBase + dosHeader->e_lfanew);

	if (ntHeader->Signature != 0x00004550) {
		LOG_ERR("nt signature is invalid!");
		exit(1);
	}

	LOG_OK("nt signature valid!");
	LOG_INFO("size of optional header = " << ntHeader->FileHeader.SizeOfOptionalHeader);


	LOG_INFO("reading (not so) optional header...");

	//the conversion to pointer is done for no other reason than the fact i like it
	PIMAGE_OPTIONAL_HEADER optionalHeader = &ntHeader->OptionalHeader;

	if (optionalHeader->Magic != 0x020B) {
		LOG_ERR("invalid Magic value (or 32bit program)!");
		exit(1);
	}

	LOG_OK("optional Magic is valid!");
	LOG_INFO("attempting to read IAT");
	
	//Alright this shit , kinda complex
	//the import table descriptor
	//each dll has one of these , this describes the data inside the IAT includeing pointers

	//find and get the first descriptor
	DWORD importsTableRVA = optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	PIMAGE_IMPORT_DESCRIPTOR importDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(imageBase + importsTableRVA);

	//the last structure is filled with NULL
	//we loop until we see a NULL to stop at the last one
	while (importDescriptor->Name != NULL) {

		//all of the descriptors data are RVA's from the imageBase
		LPCSTR dllName = (LPCSTR)(imageBase + importDescriptor->Name);
		LOG_OK("dll name = " << dllName);

		//not used , seems to be where the data is at RUNTIME
		//PIMAGE_THUNK_DATA IATRVA = (PIMAGE_THUNK_DATA)(imageBase + importDescriptor->FirstThunk);

		//used , seems to be the data ON DISC
		PIMAGE_THUNK_DATA unboundIATRVA = (PIMAGE_THUNK_DATA)(imageBase + importDescriptor->OriginalFirstThunk);

		//again , the last of these structs is filled with NULL's , see above
		while (unboundIATRVA->u1.AddressOfData != NULL) {
			PIMAGE_IMPORT_BY_NAME functionName = (PIMAGE_IMPORT_BY_NAME)(imageBase + unboundIATRVA->u1.AddressOfData);
			LOG_INFO("function: " << functionName->Name);

			//go to the next entry
			unboundIATRVA++;
		}

		//go to the next descriptor
		importDescriptor++;
	}

}