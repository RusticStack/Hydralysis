
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_140003070(int *param_1,longlong *param_2,ULONG_PTR param_3,ulonglong *param_4,uint *param_5
                  ,byte param_6)

{
  uint uVar1;
  int iVar2;
  code *pcVar3;
  char cVar4;
  bool bVar5;
  int iVar6;
  PVOID pvVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined8 uVar10;
  longlong *plVar11;
  longlong lVar12;
  int *piVar13;
  byte *pbVar14;
  uint uVar15;
  uint uVar16;
  undefined1 auStackY_138 [32];
  undefined8 in_stack_ffffffffffffff00;
  undefined4 uVar17;
  int local_d8;
  ULONG_PTR local_d0;
  longlong *local_c8;
  undefined4 local_c0;
  int local_bc;
  longlong *local_b8;
  longlong local_b0;
  longlong local_a8;
  uint *local_a0;
  ulonglong local_98;
  longlong *local_90;
  uint local_88;
  uint local_78;
  longlong local_70;
  undefined8 uStack_68;
  undefined4 local_60;
  ulonglong local_58;
  
  local_58 = DAT_14001a040 ^ (ulonglong)auStackY_138;
  local_b8 = param_2;
  local_d8 = FUN_140002cf0((longlong)param_5,param_4);
  FUN_1400026e0(param_2,param_4,(longlong)param_5,(longlong *)&local_c8);
  iVar6 = GetUnwindTryBlock(param_2,param_4,(longlong)param_5);
  if (iVar6 < local_d8) {
    FUN_140002ca0((longlong *)&local_c8,param_4,(longlong)param_5,local_d8);
    SetUnwindTryBlock(param_2,param_4,(longlong)param_5,local_d8);
  }
  else {
    local_d8 = GetUnwindTryBlock(param_2,param_4,(longlong)param_5);
  }
  if ((-2 < local_d8) && (local_d8 < (int)param_5[1])) {
    local_d0 = param_3;
    if ((*param_1 == -0x1f928c9d) &&
       (((param_1[6] == 4 && (param_1[8] + 0xe66cfae0U < 3)) && (*(longlong *)(param_1 + 0xc) == 0))
       )) {
      pvVar7 = FUN_140002290();
      if (*(longlong *)((longlong)pvVar7 + 0x20) == 0) {
        return;
      }
      pvVar7 = FUN_140002290();
      param_1 = *(int **)((longlong)pvVar7 + 0x20);
      pvVar7 = FUN_140002290();
      local_d0 = *(ULONG_PTR *)((longlong)pvVar7 + 0x28);
      FUN_140002b40(*(undefined8 *)(param_1 + 0xe));
      if ((param_1 == (int *)0x0) ||
         (((*param_1 == -0x1f928c9d && (param_1[6] == 4)) &&
          ((param_1[8] + 0xe66cfae0U < 3 && (*(longlong *)(param_1 + 0xc) == 0))))))
      goto LAB_140003611;
      pvVar7 = FUN_140002290();
      if (*(longlong *)((longlong)pvVar7 + 0x38) != 0) {
        pvVar7 = FUN_140002290();
        piVar13 = *(int **)((longlong)pvVar7 + 0x38);
        pvVar7 = FUN_140002290();
        *(undefined8 *)((longlong)pvVar7 + 0x38) = 0;
        cVar4 = FUN_140004160((longlong)param_1,piVar13);
        if (cVar4 == '\0') {
          uVar8 = FUN_140004270(piVar13);
          if ((char)uVar8 == '\0') {
                    /* WARNING: Subroutine does not return */
            FUN_140005910();
          }
          __DestructExceptionObject(param_1);
          FUN_140003c30(&local_70);
          FUN_1400044a0(&local_70,&DAT_1400190e0);
          pcVar3 = (code *)swi(3);
          (*pcVar3)();
          return;
        }
      }
    }
    uVar17 = (undefined4)((ulonglong)in_stack_ffffffffffffff00 >> 0x20);
    local_98 = param_4[1];
    local_a0 = param_5;
    if (((*param_1 == -0x1f928c9d) && (param_1[6] == 4)) && (param_1[8] + 0xe66cfae0U < 3)) {
      if (param_5[3] != 0) {
        FUN_1400027e0(&local_90,&local_a0,local_d8,param_4,(longlong)param_5);
        uVar17 = (undefined4)((ulonglong)in_stack_ffffffffffffff00 >> 0x20);
        local_c8 = local_90;
        uVar15 = local_88;
        if (local_88 < local_78) {
          do {
            lVar12 = local_90[1];
            lVar9 = (longlong)*(int *)(*local_90 + 0x10) + (ulonglong)uVar15 * 0x14;
            local_bc = *(int *)(lVar9 + lVar12);
            if (local_bc <= local_d8) {
              if (local_d8 <= *(int *)(lVar9 + 4 + lVar12)) {
                local_c0 = *(undefined4 *)(lVar9 + 8 + lVar12);
                uVar8 = 0;
                uVar1 = *(uint *)(lVar9 + 0xc + lVar12);
                local_b0 = (longlong)*(int *)(lVar9 + 0x10 + lVar12) + param_4[1];
                if (uVar1 != 0) {
                  do {
                    plVar11 = (longlong *)(local_b0 + uVar8 * 0x14);
                    local_70 = *plVar11;
                    uStack_68 = plVar11[1];
                    local_60 = *(undefined4 *)(local_b0 + 0x10 + uVar8 * 0x14);
                    iVar6 = *(int *)(*(longlong *)(param_1 + 0xc) + 0xc);
                    lVar9 = FUN_140002b00();
                    piVar13 = (int *)((longlong)iVar6 + lVar9 + 4);
                    iVar6 = *(int *)(*(longlong *)(param_1 + 0xc) + 0xc);
                    lVar9 = FUN_140002b00();
                    local_90 = local_c8;
                    for (iVar6 = *(int *)(lVar9 + iVar6); local_c8 = local_90, 0 < iVar6;
                        iVar6 = iVar6 + -1) {
                      iVar2 = *piVar13;
                      lVar9 = FUN_140002b00();
                      pbVar14 = (byte *)(iVar2 + lVar9);
                      uVar10 = FUN_140003880((byte *)&local_70,pbVar14,*(uint **)(param_1 + 0xc));
                      param_2 = local_b8;
                      uVar17 = (undefined4)((ulonglong)in_stack_ffffffffffffff00 >> 0x20);
                      if ((int)uVar10 != 0) {
                        plVar11 = FUN_1400026e0(local_b8,param_4,(longlong)param_5,&local_a8);
                        if (pbVar14 != (byte *)0x0) {
                          FUN_140002fb0((longlong)param_1,plVar11,(uint *)&local_70,pbVar14);
                        }
                        lVar12 = (longlong)uStack_68._4_4_;
                        lVar9 = FUN_140002ae0();
                        in_stack_ffffffffffffff00 = CONCAT44(uVar17,local_c0);
                        FUN_140002910(param_2,(ULONG_PTR)param_1,local_d0,(ULONG_PTR)plVar11,
                                      lVar9 + lVar12,(ULONG_PTR)param_5,local_bc,
                                      in_stack_ffffffffffffff00,&local_70,param_4,param_6);
                        local_90 = local_c8;
                        goto LAB_140003466;
                      }
                      piVar13 = piVar13 + 1;
                      local_90 = local_c8;
                    }
                    uVar16 = (int)uVar8 + 1;
                    uVar8 = (ulonglong)uVar16;
                  } while (uVar16 != uVar1);
                }
                param_2 = local_b8;
              }
            }
LAB_140003466:
            uVar17 = (undefined4)((ulonglong)in_stack_ffffffffffffff00 >> 0x20);
            uVar15 = uVar15 + 1;
          } while (uVar15 < local_78);
        }
      }
      if ((0x19930520 < (*param_5 & 0x1fffffff)) &&
         (((uVar15 = param_5[8], uVar15 != 0 && (lVar9 = FUN_140002ae0(), lVar9 + (int)uVar15 != 0))
          || (((param_5[9] & 4) != 0 && (bVar5 = FUN_140002540(param_4,(longlong)param_5), !bVar5)))
          ))) {
        if ((param_5[9] & 4) != 0) {
          pvVar7 = FUN_140002290();
          *(int **)((longlong)pvVar7 + 0x20) = param_1;
          pvVar7 = FUN_140002290();
          *(ULONG_PTR *)((longlong)pvVar7 + 0x28) = local_d0;
                    /* WARNING: Subroutine does not return */
          FUN_140005910();
        }
        uVar15 = param_5[8];
        if (uVar15 == 0) {
          piVar13 = (int *)0x0;
        }
        else {
          lVar9 = FUN_140002ae0();
          piVar13 = (int *)((int)uVar15 + lVar9);
        }
        cVar4 = FUN_140004160((longlong)param_1,piVar13);
        if (cVar4 == '\0') {
          plVar11 = FUN_1400026e0(param_2,param_4,(longlong)param_5,&local_a8);
          FUN_140002910(param_2,(ULONG_PTR)param_1,local_d0,(ULONG_PTR)plVar11,0,(ULONG_PTR)param_5,
                        -1,CONCAT44(uVar17,0xffffffff),0,param_4,param_6);
        }
      }
    }
    else if (param_5[3] != 0) {
      if (param_6 != 0) goto LAB_140003611;
      FUN_140003620(param_1,param_2,local_d0,param_4,(ULONG_PTR)param_5,local_d8);
    }
    pvVar7 = FUN_140002290();
    if (*(longlong *)((longlong)pvVar7 + 0x38) == 0) {
      return;
    }
  }
LAB_140003611:
                    /* WARNING: Subroutine does not return */
  FUN_1400059d0();
}

