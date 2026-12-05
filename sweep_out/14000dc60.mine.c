
/* WARNING: Removing unreachable block (ram,0x00014000dce0) */
/* WARNING: Removing unreachable block (ram,0x00014000dcd2) */
/* WARNING: Removing unreachable block (ram,0x00014000dc77) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_14000dc60(void)

{
  longlong lVar1;
  int *piVar2;
  undefined8 uVar3;
  byte in_register_00000600;
  
  _DAT_14001b590 = 0;
  DAT_14001b594 = 0;
  lVar1 = cpuid_Version_info(1);
  if ((*(uint *)(lVar1 + 0xc) & 0x18001000) == 0x18001000) {
    uVar3 = xinuse(0);
    if ((in_register_00000600 & (byte)uVar3 & 6) == 6) {
      _DAT_14001b590 = 1;
      DAT_14001b594 = 1;
    }
    else {
      _DAT_14001b590 = 0;
    }
  }
  if ((_DAT_14001b590 != 0) && (piVar2 = (int *)cpuid_basic_info(0), 6 < *piVar2)) {
    lVar1 = cpuid_Extended_Feature_Enumeration_info(7);
    if ((*(uint *)(lVar1 + 4) & 0x20) != 0) {
      DAT_14001b594 = 3;
      _DAT_14001b590 = 3;
      return 0;
    }
  }
  return 0;
}

