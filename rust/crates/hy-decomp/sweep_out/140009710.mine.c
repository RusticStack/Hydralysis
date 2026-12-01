
FARPROC FUN_140009710(void)

{
  longlong lVar1;
  uint uVar2;
  wchar_t *lpLibFileName;
  DWORD DVar3;
  int iVar4;
  BOOL BVar5;
  HMODULE hLibModule;
  FARPROC pFVar6;
  uint *puVar7;
  DWORD aDStackX_18 [2];
  
  if (DAT_14001d008 == (FARPROC)0xffffffffffffffff) {
    return (FARPROC)0x0;
  }
  if (DAT_14001d008 != (FARPROC)0x0) {
    return DAT_14001d008;
  }
  puVar7 = (uint *)&DAT_140012990;
  do {
    uVar2 = *puVar7;
    hLibModule = (HMODULE)(&DAT_14001b470)[uVar2];
    if (hLibModule == (HMODULE)0x0) {
      lpLibFileName = (wchar_t *)(&PTR_DAT_140012320)[uVar2];
      hLibModule = LoadLibraryExW(lpLibFileName,(HANDLE)0x0,0x800);
      if ((hLibModule != (HMODULE)0x0) ||
         ((((DVar3 = GetLastError(), DVar3 == 0x57 &&
            (iVar4 = wcsncmp(lpLibFileName,L"api-ms-",7), iVar4 != 0)) &&
           (iVar4 = wcsncmp(lpLibFileName,L"ext-ms-",7), iVar4 != 0)) &&
          (hLibModule = LoadLibraryExW(lpLibFileName,(HANDLE)0x0,0), hLibModule != (HMODULE)0x0))))
      {
        LOCK();
        lVar1 = (&DAT_14001b470)[uVar2];
        (&DAT_14001b470)[uVar2] = hLibModule;
        UNLOCK();
        if (lVar1 != 0) {
          FreeLibrary(hLibModule);
        }
        goto LAB_1400098e0;
      }
      LOCK();
      (&DAT_14001b470)[uVar2] = 0xffffffffffffffff;
      UNLOCK();
    }
    else if (hLibModule != (HMODULE)0xffffffffffffffff) {
LAB_1400098e0:
      pFVar6 = GetProcAddress(hLibModule,"CompareStringEx");
      goto LAB_14000983a;
    }
    puVar7 = puVar7 + 1;
  } while (puVar7 != (uint *)"CompareStringEx");
  pFVar6 = (FARPROC)0x0;
LAB_14000983a:
  __acrt_lock(0xe);
  aDStackX_18[0] = 0;
  BVar5 = VirtualProtect(&DAT_14001d000,0x100,4,aDStackX_18);
  if (BVar5 != 0) {
    DAT_14001d008 = pFVar6;
    if (pFVar6 == (FARPROC)0x0) {
      DAT_14001d008 = (FARPROC)0xffffffffffffffff;
    }
    LOCK();
    UNLOCK();
    BVar5 = VirtualProtect(&DAT_14001d000,0x100,2,aDStackX_18);
    if (BVar5 != 0) {
      __acrt_unlock(0xe);
      return pFVar6;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_1400059d0();
}

