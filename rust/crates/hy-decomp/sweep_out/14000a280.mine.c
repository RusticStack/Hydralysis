
void FUN_14000a280(undefined8 param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4)

{
  dword dVar1;
  int iVar2;
  
  FUN_14000a744(*param_2);
  if ((*(longlong *)*param_3 != 0) &&
     (dVar1 = *(dword *)(*(longlong *)*param_3 + 0x14), (dVar1 >> 0xd & 1) != 0)) {
    if (((((byte)dVar1 & 3) == 2) && ((dVar1 & 0xc0) != 0)) || ((dVar1 >> 0xb & 1) != 0)) {
      if ((*(char *)param_3[2] != 0) || ((*(dword *)(*(longlong *)*param_3 + 0x14) >> 1 & 1) != 0))
      {
        iVar2 = FUN_14000a4ec(*(undefined8 *)*param_3);
        if (iVar2 == -1) {
          *(undefined4 *)param_3[3] = 0xffffffff;
        }
        else {
          *(int *)param_3[1] = *(int *)param_3[1] + 1;
        }
      }
    }
    else {
      *(int *)param_3[1] = *(int *)param_3[1] + 1;
    }
  }
  FUN_14000a750(*param_4);
  return;
}

