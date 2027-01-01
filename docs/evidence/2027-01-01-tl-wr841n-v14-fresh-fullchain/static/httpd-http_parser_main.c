
undefined4 http_parser_main(int param_1)

{
  char cVar1;
  bool bVar2;
  undefined *puVar3;
  uint uVar4;
  code *pcVar5;
  int iVar6;
  uint uVar7;
  char *pcVar8;
  undefined4 uVar9;
  int iVar10;
  undefined4 *puVar11;
  int iVar12;
  uint *puVar13;
  uint uVar14;
  uint uVar15;
  undefined1 *puVar16;
  uint uVar17;
  uint uVar18;
  char *pcVar19;
  undefined *puVar20;
  int iVar21;
  undefined **ppuVar22;
  uint local_a08;
  uint local_a04;
  uint local_a00;
  undefined4 local_9fc;
  char *local_9f8;
  undefined4 local_9f4;
  undefined2 local_9f0;
  undefined2 local_9ee;
  undefined2 local_9ec;
  undefined2 local_9ea;
  undefined2 local_9e8;
  undefined2 local_9e6;
  undefined2 local_9e4;
  undefined2 local_9e0;
  undefined2 local_9de;
  undefined2 local_9dc;
  undefined2 local_9da;
  undefined2 local_9d8;
  undefined2 local_9d6;
  undefined2 local_9d4;
  undefined4 local_9d0;
  undefined4 local_9cc;
  undefined4 local_9c8;
  undefined4 local_9c4;
  uint local_9c0 [8];
  undefined1 auStack_9a0 [4];
  undefined4 local_99c;
  undefined1 auStack_990 [12];
  char local_984;
  undefined1 auStack_978 [20];
  undefined1 auStack_964 [20];
  undefined1 auStack_950 [2];
  char local_94e;
  undefined1 auStack_94d [16];
  undefined1 auStack_93d [89];
  int local_8e4;
  undefined4 local_8e0;
  undefined4 local_8dc;
  char *local_8d8;
  undefined1 *local_8d4;
  char *local_8d0;
  int local_8cc;
  undefined4 local_8c8;
  char *local_8b4;
  int local_8b0;
  code *local_8ac;
  undefined4 local_8a8;
  undefined4 local_860;
  char local_85c [1055];
  char acStack_43d [1029];
  uint local_38;
  undefined *local_34;
  char *local_30;

  (*(code *)PTR_memset_0042d800)(&DAT_004420e4,0,0x200);
  iVar6 = http_filter_fillMac(param_1);
  puVar20 = PTR_stderr_0042d858;
  uVar18 = 0;
  if (iVar6 == 0) {
    uVar17 = 0;
    uVar14 = 0;
    do {
      uVar7 = uVar14 + 1;
      uVar14 = (uint)*(byte *)(param_1 + uVar14 + 0x1024) << ((uVar14 & 3) << 3);
      uVar18 = uVar18 | (int)uVar14 >> 0x1f;
      uVar17 = uVar17 | uVar14;
      uVar14 = uVar7;
    } while (uVar7 != 6);
    bVar2 = false;
  }
  else {
    bVar2 = true;
    (*(code *)PTR_fputs_0042d814)("#Msg: Can not get MAC\n",*(undefined4 *)PTR_stderr_0042d858);
    uVar18 = 0;
    uVar17 = 0;
    (*(code *)PTR_fflush_0042d804)(*(undefined4 *)puVar20);
  }
  (*(code *)PTR_memset_0042d800)(&local_8e4,0,0x88);
  local_8c8 = 1;
  local_8b0 = -1;
  local_8a8 = *(undefined4 *)PTR_g_http_file_pTypeJs_0042d66c;
  if (bVar2) {
    uVar17 = *(uint *)(param_1 + 0x1020);
    uVar18 = 0;
  }
  local_8e4 = param_1;
  iVar6 = gdpr_getSystemGDPREntry(&local_860);
  puVar20 = PTR_g_login_0042d674;
  if (iVar6 == 0) {
    *(undefined4 *)(local_860 + 4) = 0;
    if ((*(uint *)(puVar20 + *(int *)(local_860 + 8) * 0x10) == uVar17) &&
       (*(uint *)((int)(puVar20 + *(int *)(local_860 + 8) * 0x10) + 4) == uVar18)) {
      *(undefined4 *)(local_860 + 4) = 2;
    }
  }
  else {
    iVar6 = gdpr_getNewSystemGDPREntry(&local_860);
    uVar14 = 0x193;
    if (iVar6 != 0) goto LAB_0040761c;
    *(undefined4 *)(local_860 + 4) = 0;
    *(int *)(local_860 + 8) = local_8b0;
  }
  puVar20 = PTR_g_http_authUsrInfo_0042d63c;
  iVar21 = param_1 + 0x14;
  PTR_g_http_authUsrInfo_0042d63c[0x10] = 0;
  puVar20[0x12] = 0;
  pcVar19 = acStack_43d + 1;
  iVar6 = http_stream_fgets(*(undefined4 *)(param_1 + 8),iVar21,pcVar19,0x400);
  if (iVar6 < 1) {
LAB_0040760c:
    uVar14 = 0x198;
    goto LAB_0040761c;
  }
  uVar14 = 0x19e;
  if (acStack_43d[iVar6] != '\n') goto LAB_0040761c;
  http_tool_stripLine(pcVar19,iVar6);
  pcVar8 = (char *)(*(code *)PTR_strchr_0042d7a4)(pcVar19,0x20);
  if (pcVar8 == (char *)0x0) {
LAB_00406324:
    uVar14 = 400;
  }
  else {
    iVar6 = (*(code *)PTR_memcmp_0042d7e8)(pcVar19,&DAT_00413fe8,(int)pcVar8 - (int)pcVar19);
    if (iVar6 == 0) {
      local_8e0 = 1;
    }
    else {
      iVar6 = (*(code *)PTR_memcmp_0042d7e8)(pcVar19,&DAT_00413fec,(int)pcVar8 - (int)pcVar19);
      uVar14 = 0x195;
      if (iVar6 != 0) goto LAB_0040761c;
      local_8e0 = 2;
    }
    while( true ) {
      cVar1 = pcVar8[1];
      pcVar19 = pcVar8 + 1;
      if (cVar1 != ' ') break;
      pcVar8 = pcVar19;
    }
    iVar6 = (*(code *)PTR_memcmp_0042d7e8)(pcVar19,"http://",7);
    if (iVar6 == 0) {
      pcVar19 = (char *)(*(code *)PTR_strchr_0042d7a4)(pcVar8 + 8,0x2f);
      if (pcVar19 == (char *)0x0) goto LAB_00406324;
      *pcVar19 = '/';
      local_8d0 = pcVar8 + 8;
    }
    else {
      uVar14 = 400;
      if (cVar1 != '/') goto LAB_0040761c;
    }
    for (pcVar8 = pcVar19; *pcVar8 != ' '; pcVar8 = pcVar8 + 1) {
      uVar14 = 400;
      if (*pcVar8 == '\\') goto LAB_0040761c;
    }
    iVar6 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,&DAT_00413ffc);
    uVar14 = 400;
    if (iVar6 == 0) {
      local_8d8 = pcVar19;
      pcVar19 = (char *)(*(code *)PTR_strchr_0042d7a4)(pcVar19,0x20);
      if (pcVar19 != (char *)0x0) {
        *pcVar19 = '\0';
        do {
          pcVar19 = pcVar19 + 1;
        } while (*pcVar19 == ' ');
        uVar9 = (*(code *)PTR_strlen_0042d8c4)(pcVar19);
        iVar6 = (*(code *)PTR_memcmp_0042d7e8)(pcVar19,"HTTP/1.1",uVar9);
        if (iVar6 == 0) {
          local_8dc = 2;
        }
        else {
          iVar6 = (*(code *)PTR_memcmp_0042d7e8)(pcVar19,"HTTP/1.0",uVar9);
          uVar14 = 0x1f9;
          if (iVar6 != 0) goto LAB_0040761c;
          local_8dc = 1;
        }
        local_8d4 = (undefined1 *)(*(code *)PTR_strchr_0042d7a4)(local_8d8,0x3f);
        if (local_8d4 == (undefined1 *)0x0) {
          local_8d4 = (undefined1 *)0x0;
        }
        else {
          *local_8d4 = 0;
          local_8d4 = local_8d4 + 1;
        }
        iVar6 = 0;
        uVar7 = 0;
        do {
          do {
            while( true ) {
              while( true ) {
                iVar10 = http_stream_fgets(*(undefined4 *)(param_1 + 8),iVar21,local_85c,0x400);
                puVar20 = PTR_stderr_0042d858;
                if (iVar10 < 1) goto LAB_0040760c;
                if (local_85c[iVar10 + -1] == '\n') break;
                (*(code *)PTR_fputs_0042d814)
                          ("#Msg: header line len overflow\n",*(undefined4 *)PTR_stderr_0042d858);
                (*(code *)PTR_fflush_0042d804)(*(undefined4 *)puVar20);
              }
              http_tool_stripLine(local_85c,iVar10);
              if (local_85c[0] == '\0') {
                iVar6 = http_filter_checkClientType(local_8e4);
                if (iVar6 == 1) {
                  iVar6 = http_filter_doFilter(&local_8e4);
                  pcVar19 = local_8d8;
                  if ((iVar6 == 1) &&
                     ((((local_8b4 != (char *)0x0 ||
                        (iVar6 = (*(code *)PTR_strcmp_0042d7bc)(local_8d8,&DAT_00413940), iVar6 == 0
                        )) || (iVar6 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"domain-redirect.htm")
                              , iVar6 != 0)) ||
                      (iVar6 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"qr.htm"), iVar6 != 0)))) {
                    iVar6 = http_alias_fillTarget(&local_8e4);
                    pcVar19 = local_8d8;
                    if (iVar6 == 0) {
                      uVar14 = 0x194;
                      goto LAB_0040761c;
                    }
                    iVar21 = (*(code *)PTR_strstr_0042d7c0)(local_8d8,"img/login");
                    if (((iVar21 == 0) &&
                        (iVar21 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"domain-redirect.htm"),
                        iVar21 == 0)) &&
                       ((iVar21 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,&DAT_00414060), iVar21 == 0
                        && (iVar21 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,&DAT_00414064),
                           iVar21 == 0)))) {
                      iVar21 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"qr.htm");
                      puVar20 = PTR_g_http_authUsrInfo_0042d63c;
                      if (iVar21 == 0) {
                        if (PTR_g_http_authUsrInfo_0042d63c[8] != '\0') {
                          iVar21 = (*(code *)PTR_os_getSysUpTime_0042d7e0)(&DAT_004420e0);
                          if ((iVar21 == 0) && (0x1c20 < DAT_004420e0 - *(int *)(puVar20 + 0xc))) {
                            *puVar20 = 0;
                            *(undefined4 *)(puVar20 + 0xc) = 0;
                            puVar20[8] = 0;
                          }
                          else {
                            uVar15 = *(uint *)(PTR_g_login_0042d674 + local_8b0 * 0x10);
                            uVar14 = *(uint *)((int)(PTR_g_login_0042d674 + local_8b0 * 0x10) + 4);
                            if ((uVar15 != 0 || uVar14 != 0) &&
                               ((uVar15 != uVar17 || (uVar14 != uVar18)))) goto LAB_004075fc;
                          }
                        }
                        iVar21 = http_author_hasAuthor(&local_8e4,iVar6);
                        puVar3 = PTR_os_getSysUpTime_0042d7e0;
                        puVar20 = PTR_g_http_authUsrInfo_0042d63c;
                        if (iVar21 == 0) {
                          (*(code *)PTR_os_getSysUpTime_0042d7e0)
                                    (PTR_g_http_authUsrInfo_0042d63c + 4);
                          uVar14 = 0x191;
                          goto LAB_0040761c;
                        }
                        *PTR_g_http_authUsrInfo_0042d63c = 0;
                        iVar21 = (*(code *)puVar3)(&DAT_004420e0);
                        if ((iVar21 == 0) && (600 < DAT_004420e0 - *(int *)(puVar20 + 4))) {
                          puVar11 = (undefined4 *)(PTR_g_login_0042d674 + local_8b0 * 0x10);
                          *puVar11 = 0;
                          puVar11[2] = 0;
                          puVar11[1] = 0;
                          puVar11[3] = 0;
                          iVar6 = gdpr_getSystemGDPREntry(&local_860);
                          if (iVar6 != -1) {
                            gdpr_releaseSystemGDPREntry();
                          }
                          aes_free_KeyandIv();
                          http_session_delEntry(&local_8e4);
                          (*(code *)PTR_os_getSysUpTime_0042d7e0)
                                    (PTR_g_http_authUsrInfo_0042d63c + 4);
                          uVar14 = 4;
                          goto LAB_0040761c;
                        }
                        (*(code *)PTR_os_getSysUpTime_0042d7e0)(PTR_g_http_authUsrInfo_0042d63c + 4)
                        ;
                      }
                    }
                    if ((local_8ac == (code *)PTR_http_file_main_0042d694) &&
                       (iVar6 = http_alias_doAlias(&local_8e4,iVar6), iVar6 == -1)) {
                      uVar14 = 500;
                    }
                    else {
                      if ((local_8ac != (code *)PTR_http_cgi_main_0042d69c) &&
                         ((local_8ac != (code *)PTR_http_cgi_gdpr_main_0042d6a0 &&
                          (local_8ac != (code *)PTR_http_rpm_ansi_0042d60c)))) {
                        http_parser_argStrToList(local_8d4,0x26,1);
                      }
                      do {
                        pcVar5 = local_8ac;
                        if (local_8ac == (code *)0x0) {
                          if (uVar7 == 0xffffffff) {
                            return 0;
                          }
                          return local_8c8;
                        }
                        local_8ac = (code *)0x0;
                        uVar14 = (*pcVar5)(&local_8e4);
                        (*(code *)PTR_fflush_0042d804)(*(undefined4 *)(param_1 + 0x101c));
                        if (uVar14 == 0xffffffff) {
                          return 0;
                        }
                        uVar7 = 0;
                      } while (uVar14 == 0);
                    }
                    goto LAB_0040761c;
                  }
                }
                uVar14 = 0x193;
                goto LAB_0040761c;
              }
              local_9f4 = 0x10;
              local_9c0[4] = 0;
              local_9c0[5] = 0;
              local_9c0[6] = 0;
              local_9c0[7] = 0;
              local_9c0[0] = 0;
              local_9c0[1] = 0;
              local_9c0[2] = 0;
              local_9c0[3] = 0;
              local_9f8 = (char *)0x0;
              local_9fc = 0;
              iVar10 = (*(code *)PTR_strstr_0042d7c0)(local_85c,"Mac OS");
              if (iVar10 != 0) {
                iVar6 = 1;
              }
              if ((local_85c[0] != ' ') && (local_85c[0] != '\t')) break;
LAB_004076cc:
              uVar14 = 0xffffffff;
switchD_00406928_default:
              uVar15 = uVar14 + 1;
              if (uVar17 == 0 && uVar18 == 0) goto LAB_004073f4;
LAB_004075d8:
              uVar7 = uVar14;
              if (1 < uVar15) goto LAB_0040761c;
            }
            local_30 = local_85c;
            pcVar19 = (char *)(*(code *)PTR_strchr_0042d7a4)(local_85c,0x3a);
            if (pcVar19 == (char *)0x0) goto LAB_004076cc;
            *pcVar19 = '\0';
            ppuVar22 = &PTR_s_Authorization_0042cef8;
            iVar10 = 0;
            while (*ppuVar22 != (undefined *)0x0) {
              iVar12 = http_tool_strcmpWeek(local_30);
              ppuVar22 = ppuVar22 + 2;
              if (iVar12 == 0) break;
              iVar10 = iVar10 + 1;
            }
            if ((&PTR_s_Authorization_0042cef8)[iVar10 * 2] == (undefined *)0x0) goto LAB_004076cc;
            iVar12 = http_tool_strcmpWeek((&PTR_s_Authorization_0042cef8)[iVar10 * 2],local_85c);
            puVar20 = PTR_g_http_authUsrInfo_0042d63c;
            if (iVar12 != 0) goto LAB_004076cc;
            do {
              do {
                pcVar19 = pcVar19 + 1;
                cVar1 = *pcVar19;
              } while (cVar1 == ' ');
            } while (cVar1 == '\t');
            if (cVar1 == '\0') {
              uVar14 = 0xffffffff;
              if (*(int *)(&UNK_0042cefc + iVar10 * 8) == 8) {
                uVar14 = -iVar6 | 0x193;
              }
              goto switchD_00406928_default;
            }
            uVar14 = 0xffffffff;
            switch(*(undefined4 *)(&UNK_0042cefc + iVar10 * 8)) {
            case 1:
            case 7:
              break;
            case 2:
              iVar10 = (*(code *)PTR_memcmp_0042d7e8)(pcVar19,"close",5);
              if (iVar10 == 0) {
                local_8c8 = 0;
              }
              break;
            case 3:
              if ((local_8d0 == (char *)0x0) && (DAT_004420e4 == '\0')) {
                puVar16 = &DAT_004422e4;
                local_8d0 = pcVar19;
                goto LAB_00406b6c;
              }
              if (DAT_004420e4 != '\0') {
                local_8d0 = pcVar19;
                (*(code *)PTR_cstr_strncpy_0042d930)(&DAT_004422e4,pcVar19,0x200);
                pcVar19 = &DAT_004420e4;
                goto switchD_00406928_caseD_8;
              }
              break;
            case 4:
              pcVar8 = (char *)(*(code *)PTR_strstr_0042d7c0)(pcVar19,"multipart/form-data");
              if (pcVar19 == pcVar8) {
                iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"boundary=");
                pcVar19 = (char *)(iVar10 + 9);
                if (iVar10 != 0) {
                  do {
                    while( true ) {
                      pcVar8 = pcVar19;
                      if (*pcVar8 != ' ') break;
                      pcVar19 = pcVar8 + 1;
                    }
                    pcVar19 = pcVar8 + 1;
                  } while (*pcVar8 == '\t');
                  puVar16 = (undefined1 *)(*(code *)PTR_strchr_0042d7a4)(pcVar8,0x3b);
                  if (puVar16 != (undefined1 *)0x0) {
                    *puVar16 = 0;
                  }
                  (*(code *)PTR_strncpy_0042d818)(&DAT_00441fe0,pcVar8,0xff);
                  DAT_004420df = 0;
                }
              }
              break;
            case 5:
              iVar10 = (*(code *)PTR_atol_0042d8ec)(pcVar19);
              if (iVar10 != 0) {
                local_8cc = iVar10;
              }
              break;
            case 6:
              while (*pcVar19 != '\0') {
                pcVar19 = (char *)http_parser_argIllustrate(pcVar19,0x3b,&local_9f8,&local_9fc);
                if (*local_9f8 != '\0') {
                  for (; *local_9f8 == ' '; local_9f8 = local_9f8 + 1) {
                  }
                  iVar10 = http_tool_strcmpWeek(local_9f8,"JSESSIONID");
                  if (iVar10 == 0) {
                    puVar20[0x12] = 1;
                    http_session_doSession(local_9fc,&local_8e4);
                    if (local_8b0 != -1) {
                      puVar20[0x10] = 1;
                    }
                  }
                }
              }
              break;
            case 8:
switchD_00406928_caseD_8:
              local_8b4 = pcVar19;
              if (DAT_004422e4 == '\0') {
                puVar16 = &DAT_004420e4;
LAB_00406b6c:
                (*(code *)PTR_cstr_strncpy_0042d930)(puVar16,pcVar19,0x200);
              }
              else {
                iVar10 = (*(code *)PTR_getsockname_0042d8fc)
                                   (*(undefined4 *)(local_8e4 + 8),auStack_9a0,&local_9f4);
                puVar20 = PTR_stderr_0042d858;
                if (iVar10 != 0) {
                  (*(code *)PTR_fputs_0042d814)
                            ("#Msg: getsockname error\n",*(undefined4 *)PTR_stderr_0042d858);
                  uVar14 = 0x193;
                  (*(code *)PTR_fflush_0042d804)(*(undefined4 *)puVar20);
                  goto switchD_00406928_default;
                }
                (*(code *)PTR_cnet_addrNumToStr_0042d7a0)(local_99c,local_9c0 + 4);
                uVar14 = (*(code *)PTR_strlen_0042d8c4)(local_9c0 + 4);
                pcVar8 = (char *)0x0;
                local_9c0[0] = (*(code *)PTR_strlen_0042d8c4)("tplinklogin.net");
                local_9c0[1] = (*(code *)PTR_strlen_0042d8c4)("tplinkwifi.net");
                local_9c0[2] = (*(code *)PTR_strlen_0042d8c4)("tplinkap.net");
                local_9c0[3] = (*(code *)PTR_strlen_0042d8c4)("tplinkrepeater.net");
                pcVar19 = local_8b4;
                iVar10 = (*(code *)PTR_memcmp_0042d7e8)(local_8b4,"http://",7);
                if (iVar10 == 0) {
                  pcVar8 = pcVar19 + 7;
                }
                local_9d0 = 0;
                local_9cc = 0;
                local_9c8 = 0;
                local_9c4 = 0;
                if (pcVar8 == (char *)0x0) {
LAB_004076d8:
                  uVar14 = 0x193;
                  goto switchD_00406928_default;
                }
                iVar10 = (*(code *)PTR_strdup_0042d788)(pcVar8);
                puVar20 = PTR_stderr_0042d858;
                if (iVar10 == 0) {
                  (*(code *)PTR_fputs_0042d814)
                            ("#Msg: strdup error\n",*(undefined4 *)PTR_stderr_0042d858);
                  (*(code *)PTR_fflush_0042d804)(*(undefined4 *)puVar20);
                }
                else {
                  local_30 = "";
                  uVar9 = (*(code *)PTR_strtok_0042d854)(iVar10,&DAT_00413940);
                  uVar9 = (*(code *)PTR_strtok_0042d854)(uVar9,":");
                  iVar12 = (*(code *)PTR_cnet_addrStrToNum_0042d950)(uVar9,&local_a00);
                  if (iVar12 == 0) {
                    local_9e0 = 0;
                    local_9de = 0;
                    local_38 = local_a00;
                    local_9dc = 0;
                    local_9da = 0;
                    local_9d8 = 0;
                    local_9d6 = 0;
                    local_9d4 = 0;
                    local_a04 = 0;
                    local_a08 = 0;
                    do {
                      do {
                        iVar12 = (*(code *)PTR_rdp_getNextObjStruct_0042d8a4)
                                           ("LAN_IP_INTF",&local_9e0,0x6c,auStack_950);
                        if (iVar12 != 0) {
LAB_00406e78:
                          local_9e0 = 0;
                          local_9de = 0;
                          local_9dc = 0;
                          local_9da = 0;
                          local_9d8 = 0;
                          local_9d6 = 0;
                          local_9d4 = 0;
                          iVar12 = (*(code *)PTR_rdp_getObjStruct_0042d84c)
                                             ("HTTP_CFG",&local_9e0,0x18,auStack_990);
                          if (iVar12 != 0) {
                            (*(code *)PTR_cdbg_perror_0042d900)("getRemoteHost",0x1a2,iVar12);
                          }
                          if (local_984 == '\0') goto LAB_00406fb4;
                          local_9f0 = 0;
                          local_9ee = 0;
                          local_9ec = 0;
                          local_9ea = 0;
                          local_9e8 = 0;
                          local_9e6 = 0;
                          local_9e4 = 0;
                          iVar12 = (*(code *)PTR_rdp_getObjStruct_0042d84c)
                                             ("APP_CFG",&local_9f0,0x26,auStack_978);
                          if (iVar12 != 0) {
                            (*(code *)PTR_cdbg_perror_0042d900)("getRemoteHost",0x1aa,iVar12);
                          }
                          (*(code *)PTR_strcpy_0042d768)(&local_9d0,auStack_964);
                          if ((char)local_9d0 != '\0') {
                            uVar9 = (*(code *)PTR_strlen_0042d8c4)(&local_9d0);
                            iVar12 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,&local_9d0,uVar9);
                            if (iVar12 == 0) goto LAB_00406fb4;
                          }
                          (*(code *)PTR_free_0042d7b0)(iVar10);
                          goto switchD_00406928_caseD_1;
                        }
                      } while (local_94e == '\0');
                      iVar12 = (*(code *)PTR_cnet_addrStrToNum_0042d950)(auStack_94d,&local_a04);
                      if (iVar12 != 0) {
                        uVar9 = 0x1d1;
LAB_00406e10:
                        (*(code *)PTR_cdbg_printf_0042d8dc)
                                  (8,"isValidIp",uVar9,
                                   "Error ocurrs in convertint the IPs to num format!");
                        goto LAB_00406e78;
                      }
                      iVar12 = (*(code *)PTR_cnet_addrStrToNum_0042d950)(auStack_93d,&local_a08);
                      if (iVar12 != 0) {
                        uVar9 = 0x1d6;
                        goto LAB_00406e10;
                      }
                    } while (((local_38 ^ local_a04) & local_a08) != 0);
                  }
LAB_00406fb4:
                  (*(code *)PTR_free_0042d7b0)(iVar10);
                  iVar10 = (*(code *)PTR_strcmp_0042d7bc)(pcVar8,&DAT_004422e4);
                  if (iVar10 != 0) {
                    iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,local_9c0 + 4,uVar14);
                    if (iVar10 == 0) {
LAB_00407064:
                      uVar7 = (*(code *)PTR_strlen_0042d8c4)(pcVar8);
                      if (uVar7 <= uVar14) break;
LAB_004072c4:
                      if (((pcVar8[uVar14] != '/') && (pcVar8[uVar14] != ':')) &&
                         (iVar10 = (*(code *)PTR_strcmp_0042d7bc)(local_8d8,&DAT_00413940),
                         iVar10 != 0)) goto LAB_004076d8;
                    }
                    else {
                      pcVar19 = "tplinklogin.net";
                      puVar20 = (undefined *)0x0;
                      local_34 = (undefined *)0x10;
                      do {
                        uVar14 = *(uint *)((int)local_9c0 + (int)puVar20);
                        local_30 = pcVar19;
                        iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,pcVar19,uVar14);
                        puVar20 = puVar20 + 4;
                        if (iVar10 == 0) goto LAB_00407064;
                        pcVar19 = local_30 + 0x20;
                      } while (puVar20 != local_34);
                      if (*PTR_g_http_dynDnsDomain_0042d598 == '\0') {
LAB_004070c4:
                        if (*PTR_g_http_noipDnsDomain_0042d59c != '\0') {
                          local_34 = PTR_g_http_noipDnsDomain_0042d59c;
                          uVar14 = (*(code *)PTR_strlen_0042d8c4)(PTR_g_http_noipDnsDomain_0042d59c)
                          ;
                          iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,local_34,uVar14);
                          if (iVar10 == 0) goto LAB_004072a4;
                        }
                        if (*PTR_g_http_cmxDnsDomain_0042d5a0 != '\0') {
                          local_34 = PTR_g_http_cmxDnsDomain_0042d5a0;
                          uVar14 = (*(code *)PTR_strlen_0042d8c4)(PTR_g_http_cmxDnsDomain_0042d5a0);
                          iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,local_34,uVar14);
                          if (iVar10 == 0) goto LAB_004072a4;
                        }
                        puVar20 = PTR_g_http_cmxDnsDomain_0042d5a0;
                        if (PTR_g_http_cmxDnsDomain_0042d5a0[0x80] != '\0') {
                          uVar14 = (*(code *)PTR_strlen_0042d8c4)
                                             (PTR_g_http_cmxDnsDomain_0042d5a0 + 0x80);
                          iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,puVar20 + 0x80,uVar14);
                          if (iVar10 == 0) goto LAB_004072a4;
                        }
                        puVar20 = PTR_g_http_cmxDnsDomain_0042d5a0;
                        if (PTR_g_http_cmxDnsDomain_0042d5a0[0x100] != '\0') {
                          uVar14 = (*(code *)PTR_strlen_0042d8c4)
                                             (PTR_g_http_cmxDnsDomain_0042d5a0 + 0x100);
                          iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,puVar20 + 0x100,uVar14);
                          if (iVar10 == 0) goto LAB_004072a4;
                        }
                        puVar20 = PTR_g_http_cmxDnsDomain_0042d5a0;
                        if (PTR_g_http_cmxDnsDomain_0042d5a0[0x180] != '\0') {
                          uVar14 = (*(code *)PTR_strlen_0042d8c4)
                                             (PTR_g_http_cmxDnsDomain_0042d5a0 + 0x180);
                          iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,puVar20 + 0x180,uVar14);
                          if (iVar10 == 0) goto LAB_004072a4;
                        }
                        puVar20 = PTR_g_http_cmxDnsDomain_0042d5a0;
                        if (PTR_g_http_cmxDnsDomain_0042d5a0[0x200] != '\0') {
                          uVar14 = (*(code *)PTR_strlen_0042d8c4)
                                             (PTR_g_http_cmxDnsDomain_0042d5a0 + 0x200);
                          iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,puVar20 + 0x200,uVar14);
                          if (iVar10 == 0) goto LAB_004072a4;
                        }
                        pcVar19 = local_8d8;
                        iVar10 = (*(code *)PTR_strcmp_0042d7bc)(local_8d8,&DAT_00413940);
                        if (iVar10 != 0) {
                          iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"domain-redirect.htm");
                          if (iVar10 == 0) {
                            iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"qr.htm");
                            uVar14 = 0x193;
                            if (iVar10 == 0) goto switchD_00406928_default;
                          }
                        }
                      }
                      else {
                        local_34 = PTR_g_http_dynDnsDomain_0042d598;
                        uVar14 = (*(code *)PTR_strlen_0042d8c4)(PTR_g_http_dynDnsDomain_0042d598);
                        iVar10 = (*(code *)PTR_strncmp_0042d8d8)(pcVar8,local_34,uVar14);
                        if (iVar10 != 0) goto LAB_004070c4;
LAB_004072a4:
                        uVar7 = (*(code *)PTR_strlen_0042d8c4)(pcVar8);
                        if (uVar14 < uVar7) goto LAB_004072c4;
                      }
                    }
                  }
                }
              }
              break;
            default:
              goto switchD_00406928_default;
            }
switchD_00406928_caseD_1:
            pcVar19 = local_8d8;
            iVar10 = (*(code *)PTR_strstr_0042d7c0)(local_8d8,"img/login");
            uVar14 = 0;
            if (iVar10 != 0) goto switchD_00406928_default;
            iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"domain-redirect.htm");
            uVar14 = 0;
            if (((iVar10 != 0) ||
                (iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,&DAT_00414060), iVar10 != 0)) ||
               ((iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,&DAT_00414064), iVar10 != 0 ||
                (iVar10 = (*(code *)PTR_strstr_0042d7c0)(pcVar19,"qr.htm"), iVar10 != 0))))
            goto switchD_00406928_default;
LAB_004073f4:
            (*(code *)PTR_os_getSysUpTime_0042d7e0)(&DAT_004420e0);
            iVar10 = http_filter_doFilter(&local_8e4);
            uVar4 = DAT_004420e0;
            puVar3 = PTR_stderr_0042d858;
            puVar20 = PTR_g_login_0042d674;
            uVar7 = uVar14;
          } while (iVar10 != 1);
          if (local_8b0 != -1) {
            puVar13 = (uint *)(PTR_g_login_0042d674 + local_8b0 * 0x10);
            if (*puVar13 == 0 && puVar13[1] == 0) {
              *puVar13 = uVar17;
              puVar13[1] = uVar18;
              puVar13[2] = DAT_004420e0;
            }
            else {
              if ((*puVar13 == uVar17) && (uVar15 = uVar14 + 1, puVar13[1] == uVar18))
              goto LAB_004075d8;
              iVar10 = local_8b0 * 0x10;
              puVar13 = (uint *)(PTR_g_login_0042d674 + iVar10);
              if ((-*(int *)(PTR_g_login_0042d674 + iVar10 + 0xc) ==
                   (uint)(DAT_004420e0 < DAT_004420e0 - *(int *)(PTR_g_login_0042d674 + iVar10 + 8))
                  ) && (DAT_004420e0 - *(int *)(PTR_g_login_0042d674 + iVar10 + 8) < 0x259)) {
                uVar14 = 3;
                goto LAB_0040761c;
              }
              *puVar13 = uVar17;
              puVar13[1] = uVar18;
              puVar13[2] = uVar4;
            }
            puVar13[3] = 0;
            uVar15 = uVar14 + 1;
            goto LAB_004075d8;
          }
        } while ((*(uint *)(PTR_g_login_0042d674 + 0x10) == 0 &&
                  *(uint *)(PTR_g_login_0042d674 + 0x14) == 0) ||
                ((*(uint *)(PTR_g_login_0042d674 + 0x10) == uVar17 &&
                 (*(uint *)(PTR_g_login_0042d674 + 0x14) == uVar18))));
        if ((-*(int *)(PTR_g_login_0042d674 + 0x1c) ==
             (uint)(DAT_004420e0 < DAT_004420e0 - *(int *)(PTR_g_login_0042d674 + 0x18))) &&
           (DAT_004420e0 - *(int *)(PTR_g_login_0042d674 + 0x18) < 0x259)) {
          do {
            while( true ) {
              iVar6 = http_stream_fgets(*(undefined4 *)(param_1 + 8),iVar21,local_85c,0x400);
              if (iVar6 < 1) goto LAB_0040760c;
              if (local_85c[iVar6 + -1] == '\n') break;
              (*(code *)PTR_fputs_0042d814)
                        ("#Msg: header line len overflow\n",*(undefined4 *)puVar3);
              (*(code *)PTR_fflush_0042d804)(*(undefined4 *)puVar3);
            }
            http_tool_stripLine(local_85c,iVar6);
          } while (local_85c[0] != '\0');
          uVar14 = 3;
        }
        else {
          *(uint *)(PTR_g_login_0042d674 + 0x10) = uVar17;
          *(uint *)(puVar20 + 0x14) = uVar18;
          *(uint *)(puVar20 + 0x18) = uVar4;
          *(undefined4 *)(puVar20 + 0x1c) = 0;
LAB_004075fc:
          uVar14 = 0x191;
        }
      }
    }
  }
LAB_0040761c:
  FUN_00405b50(uVar14,&local_8e4);
  (*(code *)PTR_fflush_0042d804)(*(undefined4 *)(param_1 + 0x101c));
  return local_8c8;
}
