/**
 * Copyright 2023 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <assert.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/filter.h>
#include <netinet/ether.h>
#include <netpacket/packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>
#include <openssl/rand.h>
#include <algorithm>
#include <memory>
#include <vector>
#include "em.h"
#include "em_msg.h"
#include "em_cmd.h"
#include "em_cmd_exec.h"

bool get_target_bss_channel_info(dm_easy_mesh_t *dm, em_cmd_steer_params_t *params)
{
    mac_address_t zero_mac = {0};
    em_op_class_info_t *op_class_info;

    if ((dm == NULL) || (params == NULL) ||
        (memcmp(params->target, zero_mac, sizeof(mac_address_t)) == 0)) {
        return false;
    }

    em_bss_info_t *target_bss = dm->get_bss_info_with_mac(params->target);
    if (target_bss == NULL) {
        em_printfout("Target BSS:%s not found in dm (num_bss:%u)", util::mac_to_string(params->target).c_str(), dm->get_num_bss());
        return false;
    }

    unsigned int current_count = 0;
    for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
        op_class_info = dm->get_op_class_info(i);
        if ((op_class_info == NULL)) {
            continue;
        }
        current_count++;

        if (memcmp(op_class_info->id.ruid, target_bss->ruid.mac, sizeof(mac_address_t)) != 0) {
            continue;
        }

        if ((params->target_op_class == 0 || params->target_channel == 0) &&
            (op_class_info->op_class != 0 && op_class_info->channel != 0)) {
            params->target_op_class = op_class_info->op_class;
            params->target_channel = op_class_info->channel;
            break;
        }
    }

    if (params->target_op_class == 0 || params->target_channel == 0) {
        em_printfout("No valid op_class/channel found for target BSS:%s", util::mac_to_string(params->target).c_str());
        return false;
    }
    return true;
}

int em_steering_t::deauth_non_11v_client(em_sta_info_t *sta_info, bssid_t bssid)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    em_cmd_deauth_params_t	*deauth_param;
    dm_easy_mesh_t *dm = NULL;
    dm_sta_t *sta = NULL;

    dm = get_data_model();
    sta = dm->find_sta(sta_info->id, bssid);
    if(sta == NULL) {
        em_printfout("STA not found");
        return -1;
    }

    deauth_param = reinterpret_cast<em_cmd_deauth_params_t *> (buff);
    memset(deauth_param, 0, sizeof(em_cmd_deauth_params_t));

    deauth_param->num = 1;
    deauth_param->params[0].reason = INVALID_AUTHENTICATION;
    memcpy(deauth_param->params[0].sta_mac, sta_info->id, sizeof(mac_address_t));
    memcpy(deauth_param->params[0].bssid, bssid, sizeof(bssid_t));

    em_printfout("Steering non-11v client: sta=%s, bssid=%s", util::mac_to_string(sta_info->id).c_str(),
        util::mac_to_string(bssid).c_str());
    get_mgr()->io_process(em_bus_event_type_deauth_sta, reinterpret_cast<unsigned char *> (deauth_param), sizeof(em_cmd_deauth_params_t));

        return 0;
}



int em_steering_t::enforce_client_assoc_ctrl(em_sta_info_t *sta_info, bssid_t bssid)
{
    em_client_assoc_ctrl_req_t *assoc_ctrl_req;
    unsigned char buff[MAX_EM_BUFF_SZ];
    dm_easy_mesh_t *dm = NULL;
    dm_sta_t *sta = NULL;

    dm = get_data_model();
    sta = dm->find_sta(sta_info->id, bssid);
    if(sta == NULL) {
        em_printfout("STA not found");
        return -1;
    }
    assoc_ctrl_req = reinterpret_cast<em_client_assoc_ctrl_req_t *> (buff);
    memset(assoc_ctrl_req, 0, sizeof(em_client_assoc_ctrl_req_t));

    memcpy(&assoc_ctrl_req->bssid, bssid, sizeof(bssid_t));
    assoc_ctrl_req->assoc_control = 0x00;
    assoc_ctrl_req->sta_count = 1;
    assoc_ctrl_req->validity_period = htons(EM_CAC_REQ_VALIDITY_PERIOD);
    memcpy(assoc_ctrl_req->sta_list, sta->get_sta_info()->id, sizeof(mac_address_t));

    get_mgr()->io_process(em_bus_event_type_client_assoc_ctrl_req, reinterpret_cast<unsigned char *> (assoc_ctrl_req), sizeof(em_client_assoc_ctrl_req_t));

    return 0;
}

int em_steering_t::send_client_assoc_ctrl_req_msg()
{
    em_cmd_t *pcmd = get_current_cmd();
    dm_easy_mesh_t *dm = get_data_model();

    if (!pcmd || !dm)
        return -1;

    em_cmd_client_assoc_params_t *assoc_param = &pcmd->m_param.u.client_assoc_params;

    if (assoc_param->sta_count == 0 || assoc_param->sta_count > MAX_STA_LIST) {
        em_printfout("ERROR: Invalid sta_count=%u (max %u)", assoc_param->sta_count, MAX_STA_LIST);
        set_state(em_state_ctrl_configured);
        return -1;
    }

    if (assoc_param->assoc_control != ASSOC_CONTROL_BLOCK && assoc_param->assoc_control != ASSOC_CONTROL_UNBLOCK) {
        em_printfout("ERROR: Invalid assoc_control=%u. Allowed: 0 (Block), 1 (Unblock)",
                 assoc_param->assoc_control);
        set_state(em_state_ctrl_configured);
        return -1;  // Reject request
    }

    for (unsigned int j = 0; j < dm->m_num_bss; j++) {
        if ((memcmp(assoc_param->bssid, dm->m_bss[j].m_bss_info.bssid.mac, sizeof(mac_address_t)) == 0) &&
         (memcmp(dm->m_bss[j].m_bss_info.ruid.mac, get_radio_interface_mac(), sizeof(mac_address_t)) == 0) &&
         (dm->m_bss[j].m_bss_info.vap_mode == em_vap_mode_ap)) {

            em_client_assoc_ctrl_req_t assoc_ctrl;
            memset(&assoc_ctrl, 0, sizeof(assoc_ctrl));

            memcpy(&assoc_ctrl.bssid, &assoc_param->bssid, sizeof(bssid_t));

            assoc_ctrl.assoc_control  = assoc_param->assoc_control;
            assoc_ctrl.validity_period = htons(assoc_param->validity_period);
            assoc_ctrl.sta_count = assoc_param->sta_count;
            for (uint8_t i = 0; i < assoc_param->sta_count; i++) {
                memcpy(&assoc_ctrl.sta_list[i], &assoc_param->sta_list[i], sizeof(mac_address_t));
            }
            send_client_assoc_ctrl_req_msg(&assoc_ctrl);
            break;
        }
    }

    return 0;
}

int em_steering_t::send_persisted_assoc_ctrl_req(const unsigned char *bssid, unsigned char assoc_control,
            unsigned short validity_period, unsigned char sta_count, const mac_address_t *sta_list)
{
    em_client_assoc_ctrl_req_t assoc_ctrl;

    if ((bssid == NULL) || (sta_list == NULL) || (sta_count == 0) || (sta_count > MAX_STA_LIST)) {
        return -1;
    }

    if ((assoc_control != ASSOC_CONTROL_BLOCK) && (assoc_control != ASSOC_CONTROL_UNBLOCK)) {
        return -1;
    }

    memset(&assoc_ctrl, 0, sizeof(assoc_ctrl));
    memcpy(assoc_ctrl.bssid, bssid, sizeof(bssid_t));
    assoc_ctrl.assoc_control = assoc_control;
    assoc_ctrl.validity_period = htons(validity_period);
    assoc_ctrl.sta_count = sta_count;
    memcpy(assoc_ctrl.sta_list, sta_list, static_cast<size_t> (sta_count) * sizeof(mac_address_t));

    return send_client_assoc_ctrl_req_msg(&assoc_ctrl);
}

int em_steering_t::send_client_assoc_ctrl_req_msg(em_client_assoc_ctrl_req_t *assoc_ctrl)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_client_assoc_ctrl_req;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_client_assoc_ctrl_req;

    size_t tlv_value_len = sizeof(bssid_t) + sizeof(unsigned char) + sizeof(unsigned short) + sizeof(unsigned char) +
         (static_cast<size_t>(assoc_ctrl->sta_count) * sizeof(mac_address_t));

    memcpy(tlv->value, assoc_ctrl, tlv_value_len);
    tlv->len = htons(tlv_value_len);

    tmp += (sizeof (em_tlv_t) + tlv_value_len);
    len += (sizeof (em_tlv_t) + tlv_value_len);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));

    if (em_msg_t(em_msg_type_client_assoc_ctrl_req, em_profile_type_3, buff, static_cast<unsigned int> (len)).validate(errors) == 0) {
        printf("Client Assoc Control Request msg validation failed\n");
        return -1;
    }

    if (send_frame(buff, static_cast<unsigned int> (len))  < 0) {
        printf("%s:%d: Client Assoc Control Request msg send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    m_client_assoc_ctrl_req_tx_cnt++;
    m_client_assoc_ctrl_req_msg_id= ntohs(cmdu->id);
    em_printfout("Client Assoc Control Request (%d) Send Successful, msg_id:%u\n", m_client_assoc_ctrl_req_tx_cnt, m_client_assoc_ctrl_req_msg_id);

    return static_cast<int> (len);
}

/* Agile Multiband STA: WFA MBO-OCE vendor IE (OUI 50:6f:9a, type 0x16) in the
 * stored (re)association request. BSS Transition support alone is not enough. */
static bool sta_is_agile_multiband(const em_sta_info_t *sta_info)
{
    static const unsigned char mbo_oui_type[] = { 0x50, 0x6f, 0x9a, 0x16 };
    const unsigned char *body = sta_info->frame_body;
    unsigned int len = sta_info->frame_body_len;
    unsigned int offset;

    if (len > sizeof(sta_info->frame_body)) {
        return false;
    }
    offset = dm_sta_t::get_assoc_frame_ie_offset(body, len);
    while (offset + 2 <= len) {
        unsigned char id = body[offset];
        unsigned char ie_len = body[offset + 1];

        if (offset + 2 + ie_len > len) {
            break;
        }
        if ((id == tag_vendor_specific) && (ie_len >= sizeof(mbo_oui_type)) &&
            (memcmp(body + offset + 2, mbo_oui_type, sizeof(mbo_oui_type)) == 0)) {
            return true;
        }
        offset += 2 + ie_len;
    }
    return false;
}

int em_steering_t::send_client_steering_req_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_client_steering_req;
    short sz = 0;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;
    em_device_info_t *dev_info;
    bool use_profile2;
    bool agile_multiband;
    em_cmd_steer_params_t *params = &get_current_cmd()->m_param.u.steer_params;
    dm_sta_t *sta;
    em_sta_info_t *sta_info;
    mac_addr_str_t sta_mac_str;

    dm = get_data_model();
    if(dm == NULL) {
        printf("%s:%d: Data model not found\n", __func__, __LINE__);
        return -1;
    }

    dev_info = dm->get_device_info();
    if(dev_info == NULL) {
        printf("%s:%d: Device info not found\n", __func__, __LINE__);
        return -1;
    }

    sta = dm->get_first_sta(params->sta_mac);
    if(sta == NULL) {
        printf("%s:%d: STA not found\n", __func__, __LINE__);
        return -1;
    }

    sta_info = sta->get_sta_info();
    if(sta_info == NULL) {
        printf("%s:%d: STA info not found\n", __func__, __LINE__);
        return -1;
    }

    if ((params->target_op_class == 0) || (params->target_channel == 0)) {
        bool resolved = get_target_bss_channel_info(dm, params);

        //Search across all data models (target BSS may be on a different device)
        if (!resolved && get_mgr() != NULL) {
            em_t *iter_em = static_cast<em_t *>(hash_map_get_first(get_mgr()->m_em_map));
            while (iter_em != NULL && !resolved) {
                dm_easy_mesh_t *iter_dm = iter_em->get_data_model();
                if (iter_dm != NULL && iter_dm != dm) {
                    resolved = get_target_bss_channel_info(iter_dm, params);
                }
                iter_em = static_cast<em_t *>(hash_map_get_next(get_mgr()->m_em_map, iter_em));
            }
        }

        if (resolved) {
            em_printfout("resolved target op_class:%u channel:%u from target bssid:%s", params->target_op_class,
                params->target_channel, util::mac_to_string(params->target).c_str());
        } else {
            em_printfout("unable to resolve target op_class/channel from target bssid:%s", util::mac_to_string(params->target).c_str());
        }
    }

    use_profile2 = (dev_info != NULL && dev_info->profile >= em_profile_type_2);
    agile_multiband = sta_is_agile_multiband(sta_info);
    em_printfout("profile:%d use_profile2:%d multi_band_cap:%d agile_multiband:%d sta_mac:%s", dev_info->profile, use_profile2,
        sta_info->multi_band_cap, agile_multiband, dm_easy_mesh_t::macbytes_to_string(params->sta_mac, sta_mac_str));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // 17.2.29 Steering Request TLV/ Profile-2 Steering Request TLV 17.2.57
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    if (use_profile2 && sta_info->multi_band_cap && agile_multiband) {
        // 17.2.57 Profile-2 Steering Request TLV
        tlv->type = em_tlv_type_profile2_steering_request;
        sz = create_profile2_btm_request_tlv(tlv->value);
    } else {
        // 17.2.29 Steering Request TLV
        tlv->type = em_tlv_type_steering_request;
        sz = create_btm_request_tlv(tlv->value);
    }
    tlv->len = htons(static_cast<short unsigned int> (sz));

	tmp += (sizeof(em_tlv_t) + static_cast<size_t> (sz));
	len += (sizeof(em_tlv_t) + static_cast<size_t> (sz));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));

    if (em_msg_t(em_msg_type_client_steering_req, em_profile_type_3, buff, static_cast<unsigned int> (len)).validate(errors) == 0) {
        printf("Client Steering Request msg validation failed\n");
        return -1;
    }

    if (send_frame(buff, static_cast<unsigned int> (len))  < 0) {
        printf("%s:%d: Client Steering Request msg send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    m_client_steering_req_tx_cnt++;
    printf("%s:%d: Client Steering Request (%d) Send Successful\n", __func__, __LINE__, m_client_steering_req_tx_cnt);

    return static_cast<int> (len);
}

int em_steering_t::send_btm_report_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_client_steering_btm_rprt;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    short sz = 0;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();
    em_device_info_t *dev_info;

    dev_info = dm->get_device_info();
    if (dev_info == NULL) {
        printf("%s:%d: Device info not found\n", __func__, __LINE__);
        return -1;
    }

    memcpy(tmp, dm->get_controller_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // 17.2.30 Steering BTM Report TLV format
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_steering_btm_rprt;
    sz = create_btm_report_tlv(tlv->value);
    tlv->len = htons(static_cast<short unsigned int> (sz));

	tmp += (sizeof(em_tlv_t) + static_cast<size_t> (sz));
	len += (sizeof(em_tlv_t) + static_cast<size_t> (sz));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof(em_tlv_t));
    len += (sizeof(em_tlv_t));

    if (em_msg_t(em_msg_type_client_steering_btm_rprt, dev_info->profile, buff, static_cast<unsigned int> (len)).validate(errors) == 0) {
        printf("%s:%d: Steering BTM report validation failed\n", __func__, __LINE__);
        return -1;
    }

    if (send_frame(buff, static_cast<unsigned int> (len))  < 0) {
        printf("%s:%d: Steering BTM report send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    printf("%s:%d: Steering BTM report send success\n", __func__, __LINE__);

    return static_cast<int> (len);
}

int em_steering_t::send_1905_ack_message(mac_addr_t sta_mac, unsigned short msg_id, unsigned char reason, unsigned char *src, unsigned char *dst)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_1905_ack;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    short sz = 0;
    unsigned char reason_code = 0;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();
    mac_address_t zero_mac = {0};

    if(src == NULL || dst == NULL) {
        em_printfout("src or dst is NULL");
        return -1;
    }

    memcpy(tmp, const_cast<unsigned char *> (dst), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, const_cast<unsigned char *> (src), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    if (reason != 0) {
        //17.2.36 Error Code TLV format
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_error_code;
        reason = reason == -1 ? 0x00 : reason;
        sz = create_error_code_tlv(tlv->value, reason, sta_mac);
        tlv->len = htons(static_cast<short unsigned int> (sz));

        tmp += (sizeof(em_tlv_t) + static_cast<size_t> (sz));
        len += (sizeof(em_tlv_t) + static_cast<size_t> (sz));
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof(em_tlv_t));
    len += (sizeof(em_tlv_t));

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_3, buff, static_cast<unsigned int> (len)).validate(errors) == 0) {
        printf("%s:%d: 1905 ACK validation failed\n", __func__, __LINE__);
        return -1;
    }

    if (send_frame(buff, static_cast<unsigned int> (len))  < 0) {
        printf("%s:%d: 1905 ACK send failed, error:%d\n", __func__, __LINE__, errno);
        return 0;
    }
    printf("%s:%d: 1905 ACK send success\n", __func__, __LINE__);

    return static_cast<int> (len);
}

int em_steering_t::send_consolidated_1905_ack_message(const std::vector<const unsigned char*>& sta_list,
    unsigned short msg_id, unsigned char reason, unsigned char *dst)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_1905_ack;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    short sz = 0;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();
    mac_address_t zero_mac = {0};

    if (sta_list.empty()) {
        em_printfout("%s:%d: Empty STA list provided", __func__, __LINE__);
        return -1;
    }

    if (memcmp(dm->get_ctrl_al_interface_mac(), zero_mac, sizeof(mac_address_t)) != 0) {
        memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    } else if (dst != nullptr) {
        memcpy(tmp, const_cast<unsigned char *> (dst), sizeof(mac_address_t));
    } else {
        em_printfout("%s:%d: no valid destination MAC address available", __func__, __LINE__);
        return 0;
    }
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // Add Error Code TLVs (only needed when reason != 0)
    if (reason != 0) {
        for (const auto *sta_mac : sta_list) {
            const short err_sz = static_cast<short>(sizeof(unsigned char) + sizeof(mac_address_t));
            if (len + sizeof(em_tlv_t) + static_cast<size_t>(err_sz) + sizeof(em_tlv_t) > MAX_EM_BUFF_SZ) {
               em_printfout("%s:%d: Buffer overflow - too many STAs in single message", __func__, __LINE__);
               return -1;
            }
            // 17.2.36 Error Code TLV format
            tlv = reinterpret_cast<em_tlv_t *>(tmp);
            tlv->type = em_tlv_type_error_code;
            sz = create_error_code_tlv(tlv->value, reason, sta_mac);
            tlv->len = htons(static_cast<short unsigned int>(sz));
            tmp += (sizeof(em_tlv_t) + static_cast<size_t>(sz));
            len += (sizeof(em_tlv_t) + static_cast<size_t>(sz));
        }
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof(em_tlv_t));
    len += (sizeof(em_tlv_t));

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_3, buff, static_cast<unsigned int> (len)).validate(errors) == 0) {
        em_printfout("%s:%d: Consolidated 1905 ACK validation failed", __func__, __LINE__);
        return -1;
    }

    if (send_frame(buff, static_cast<unsigned int> (len))  < 0) {
        em_printfout("%s:%d: Consolidated 1905 ACK send failed, error:%d", __func__, __LINE__, errno);
        return -1;
    }
    em_printfout("%s:%d: Consolidated 1905 ACK send success for %zu STAs", __func__, __LINE__, sta_list.size());

    return static_cast<int> (len);
}

short em_steering_t::create_btm_request_tlv(unsigned char *buff)
{
    size_t len = 0;
    em_steering_req_t *req = reinterpret_cast<em_steering_req_t *> (buff);
    em_cmd_steer_params_t *params = &get_current_cmd()->m_param.u.steer_params;

    //memcpy(&req->bssid, get_data_model()->m_bss[0].m_bss_info.bssid.mac, sizeof(bssid_t));
    memcpy(&req->bssid, params->source, sizeof(bssid_t));
    req->req_mode                           = static_cast<unsigned char>(params->request_mode) & 0x01;
    req->btm_dissoc_imminent                = params->disassoc_imminent;
    req->btm_abridged                       = params->btm_abridged;
    req->btm_link_removal_imminent = params->link_removal_imminent;
    if(params->request_mode == 1)
    {
        //ignore this
    req->steering_opportunity_window        = 0;
    } else {
        req->steering_opportunity_window    = htons(static_cast<short unsigned int> (params->steer_opportunity_win));
    }
    req->btm_dissoc_timer                   = htons(static_cast<uint16_t> (params->btm_disassociation_timer));
    req->sta_list_count                     = 1;
    memcpy(req->sta_mac_addr, params->sta_mac, sizeof(mac_addr_t));

    req->target_bssid_list_count            = params->request_mode ? static_cast<unsigned char>(0x01) : static_cast<unsigned char>(0x00);
    if(req->target_bssid_list_count) {
        memcpy(req->target_bssids, params->target, sizeof(mac_addr_t));
        req->target_bss_op_class                = static_cast<unsigned char> (params->target_op_class);
        req->target_bss_channel_num             = static_cast<unsigned char> (params->target_channel);
    }
    len += req->target_bssid_list_count ? sizeof(em_steering_req_t) : sizeof(em_steering_req_t) - sizeof(mac_address_t) - 3 * sizeof(unsigned char);

    return static_cast<short> (len);
}

short em_steering_t::create_btm_report_tlv(unsigned char *buff)
{
    short len = 0;
    unsigned char *tmp = buff;
    em_cmd_t *pcmd = get_current_cmd();
    em_cmd_btm_report_params_t  *btm_report_param = &pcmd->m_param.u.btm_report_params;

    memcpy(tmp, &btm_report_param->source, sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<short> (sizeof(mac_address_t));

    memcpy(tmp, &btm_report_param->sta_mac, sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<short> (sizeof(mac_address_t));

    memcpy(tmp, &btm_report_param->status_code, sizeof(unsigned char));
    tmp += sizeof(unsigned char);
    len += static_cast<short> (sizeof(unsigned char));

    // Per EasyMesh 17.2.30: Target BSSID is present only when status_code == 0 (accepted)
    if (btm_report_param->status_code == BTM_STATUS_ACCEPT) {
        memcpy(tmp, &btm_report_param->target, sizeof(mac_address_t));
        tmp += sizeof(mac_address_t);
        len += static_cast<short> (sizeof(mac_address_t));
    }

    return len;
}

short em_steering_t::create_error_code_tlv(unsigned char *buff, int val, const mac_addr_t sta_mac)
{
    short len = 0;
    unsigned char *tmp = buff;

    memcpy(tmp, &val, sizeof(unsigned char));
    tmp += sizeof(unsigned char);
    len += static_cast<short> (sizeof(unsigned char));

    memcpy(tmp, sta_mac, sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<short> (sizeof(mac_address_t));

    return len;
}

short em_steering_t::create_profile2_btm_request_tlv(unsigned char *buff)
{
    size_t len = 0;
    em_profile2_steering_req_t *req = reinterpret_cast<em_profile2_steering_req_t *> (buff);
    em_cmd_steer_params_t *params = &get_current_cmd()->m_param.u.steer_params;

    if(buff == NULL) {
        em_printfout("buff is NULL");
        return -1;
    }
    memcpy(&req->bssid, params->source, sizeof(bssid_t));
    req->req_mode                           = static_cast<unsigned char>(params->request_mode) & 0x01;
    req->btm_dissoc_imminent                = params->disassoc_imminent;
    req->btm_abridged                       = params->btm_abridged;
    req->reserved                           = 0;
    if (params->request_mode == 1) {
        req->steering_opportunity_window    = 0;
    } else {
        req->steering_opportunity_window    = htons(static_cast<unsigned short>(params->steer_opportunity_win));
    }
    req->btm_dissoc_timer                   = htons(static_cast<uint16_t>(params->btm_disassociation_timer));
    req->sta_list_count                     = static_cast<unsigned char>(0x01);
    memcpy(req->sta_mac_addr, params->sta_mac, sizeof(mac_addr_t));

    req->target_bssid_list_count            = params->request_mode ? static_cast<unsigned char>(0x01) : static_cast<unsigned char>(0x00);
    if(req->target_bssid_list_count) {
        memcpy(req->target_bss_info.target_bssid, params->target, sizeof(bssid_t));
        req->target_bss_info.target_bss_op_class    = static_cast<unsigned char>(params->target_op_class);
        req->target_bss_info.target_bss_channel_num = static_cast<unsigned char>(params->target_channel);
        req->target_bss_info.target_bss_reason_code = static_cast<unsigned char>(0x06);
    }
    len += req->target_bssid_list_count ? sizeof(em_profile2_steering_req_t) : sizeof(em_profile2_steering_req_t) - sizeof(mac_address_t) - 3 * sizeof(unsigned char);

    return static_cast<short>(len);
}

static bool is_sta_in_steering_policy_list(dm_easy_mesh_t *dm, const unsigned char *sta_mac, em_policy_id_type_t policy_type)
{
    unsigned int i, j;

    if (dm == NULL || sta_mac == NULL) {
        em_printfout("%s:%d: dm or sta_mac is NULL\n", __func__, __LINE__);
        return false;
    }

    for (dm_policy_t *pi = dm->m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(dm->m_policy_map)) : NULL;
         pi != NULL;
         pi = static_cast<dm_policy_t *>(hash_map_get_next(dm->m_policy_map, pi))) {
        if (pi->m_policy.id.type != policy_type) {
            continue;
        }
        for (j = 0; j < pi->m_policy.num_sta; j++) {
            if (memcmp(pi->m_policy.sta_mac[j], sta_mac, sizeof(mac_address_t)) == 0) {
                return true;
            }
        }
    }

    return false;
}

int em_steering_t::handle_client_steering_req(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    em_cmdu_t *cmdu;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    mac_addr_str_t mac_str, bssid_str;
    mac_addr_t sta_mac = {0};
    bssid_t source_bssid = {0};
    em_steering_req_t *steer_req_p1 = NULL;
    em_profile2_steering_req_t *steer_req_p2 = NULL;
    unsigned char req_mode = 0, *tlv_ptr = NULL, *end_ptr = NULL;
    bool disassoc_imminent = false, is_profile2 = false, sta_is_11v = false;
    unsigned int disassoc_timer = 0, steer_opp_win = 0;
    dm_easy_mesh_t *dm = NULL;
    dm_sta_t *sta = NULL;
    em_sta_info_t *sta_info = NULL;

    if (em_msg_t(em_msg_type_client_steering_req, em_profile_type_2, buff, len).validate(errors) == 0) {
        printf("%s:%d:Client Steering Request message validation failed\n", __func__, __LINE__);
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    tlv_ptr = reinterpret_cast<unsigned char *>(tlv);
    end_ptr = buff + len;
    cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    dm = get_data_model();

    while (tlv_ptr < end_ptr) {
        em_tlv_t *cur_tlv = reinterpret_cast<em_tlv_t *>(tlv_ptr);
        if (cur_tlv->type == em_tlv_type_eom) {
            break;
        }
        if (cur_tlv->type == em_tlv_type_profile2_steering_request) {
            // Profile-2 Steering Request TLV found — use it (preferred)
            is_profile2 = true;
            steer_req_p2 = reinterpret_cast<em_profile2_steering_req_t *>(&cur_tlv->value);
            dm_easy_mesh_t::macbytes_to_string(steer_req_p2->sta_mac_addr, mac_str);
            memcpy(sta_mac, steer_req_p2->sta_mac_addr, sizeof(mac_addr_t));
            memcpy(source_bssid, steer_req_p2->bssid, sizeof(bssid_t));

            req_mode = steer_req_p2->req_mode;
            disassoc_imminent = steer_req_p2->btm_dissoc_imminent;
            disassoc_timer = ntohs(steer_req_p2->btm_dissoc_timer);
            steer_opp_win = ntohs(steer_req_p2->steering_opportunity_window);
            sta = dm->find_sta(steer_req_p2->sta_mac_addr, steer_req_p2->bssid);

            break;
        } else if (cur_tlv->type == em_tlv_type_steering_request) {
            // Fallback to Profile-1 Steering Request TLV
            steer_req_p1 = reinterpret_cast<em_steering_req_t *>(&cur_tlv->value);
            dm_easy_mesh_t::macbytes_to_string(steer_req_p1->sta_mac_addr, mac_str);
            memcpy(sta_mac, steer_req_p1->sta_mac_addr, sizeof(mac_addr_t));
            memcpy(source_bssid, steer_req_p1->bssid, sizeof(bssid_t));

            req_mode = steer_req_p1->req_mode;
            disassoc_imminent = steer_req_p1->btm_dissoc_imminent;
            disassoc_timer = ntohs(steer_req_p1->btm_dissoc_timer);
            steer_opp_win = ntohs(steer_req_p1->steering_opportunity_window);
            sta = dm->find_sta(steer_req_p1->sta_mac_addr, steer_req_p1->bssid);

            break;
        }
        tlv_ptr += sizeof(em_tlv_t) + ntohs(cur_tlv->len);
    }

    if(!steer_req_p1 && !steer_req_p2) {
        em_printfout("No Steering Request TLV (Profile-1 or Profile-2) found in message");
        send_1905_ack_message(sta_mac, ntohs(cmdu->id), -1, dm->get_agent_al_interface_mac(), dm->get_controller_interface_mac());
        return -1;
    }

    if(sta == NULL) {
        em_printfout("STA not found");
        send_1905_ack_message(sta_mac, ntohs(cmdu->id), 2, dm->get_agent_al_interface_mac(), dm->get_controller_interface_mac());
        return -1;
    }
    sta_info = sta->get_sta_info();

    send_1905_ack_message(sta_mac, ntohs(cmdu->id), 0, dm->get_agent_al_interface_mac(), dm->get_controller_interface_mac());

    /* Steering opportunity: STA in Local Steering Disallowed list → do not steer */
    if (((req_mode & 0x01) == em_steering_req_mode_opportunity) && is_sta_in_steering_policy_list(dm, sta_mac, em_policy_id_type_steering_local)) {
        em_printfout("%s:%d STA %s is in Local Steering Disallowed list, skip opportunity steer\n", __func__, __LINE__, mac_str);
        return 0;
    }

    /* Mandate/Opportunity: STA in BTM Steering Disallowed list → force disassoc (no BTM) */
    if (is_sta_in_steering_policy_list(dm, sta_mac, em_policy_id_type_steering_btm)) {
        em_printfout("%s:%d STA %s is in BTM Steering Disallowed list, force deauth\n", __func__, __LINE__, mac_str);
        if (deauth_non_11v_client(sta_info, source_bssid) != 0) {
            em_printfout("%s:%d Failed to Deauthenticate BTM-disallowed STA: sta=%s, bssid=%s\n", __func__, __LINE__, mac_str, bssid_str);
        }
        return 0;
    }

    sta_is_11v = sta_info->multi_band_cap;
    if(!sta_is_11v && (req_mode & 0x01) == em_steering_req_mode_mandate) {
        em_printfout("Triggering Deauthentication for non-11v client: sta=%s, bssid=%s", mac_str, bssid_str);
        if(deauth_non_11v_client(sta_info, source_bssid) != 0) {
            em_printfout("Failed to Deauthentication non-11v client: sta=%s, bssid=%s", mac_str, bssid_str);
        }

        return 0;
    } else if(!sta_is_11v) { //Opportunity Steering
        em_sta_timer_t params;

        memset(&params, 0, sizeof(params));
        if(sta_info->rcpi < 80 || disassoc_imminent) {
            em_printfout("Enforcing Client Assoc control request for sta=%s, bssid=%s", mac_str, dm_easy_mesh_t::macbytes_to_string(source_bssid, bssid_str));
            if(enforce_client_assoc_ctrl(sta_info, source_bssid) != 0) {
                em_printfout("Failed to enforce Client Assoc control request for sta=%s, bssid=%s", mac_str, bssid_str);
            }
        }

        memcpy(params.sta_mac, sta_info->id, sizeof(mac_address_t));
        memcpy(params.source_bssid, source_bssid, sizeof(bssid_t));

        get_mgr()->io_process(em_bus_event_type_steering_window_expired, reinterpret_cast<unsigned char *>(&params), sizeof(em_sta_timer_t));

        return 0;
    }

     if ((req_mode & 0x01) == em_steering_req_mode_opportunity && steer_opp_win > 0) {
        em_sta_timer_t start_steer_opp_timer_params;

        if(sta_info->sta_timer_active & (em_sta_timer_type_steer_opp | em_sta_timer_type_disassoc)) {
            em_printfout("Timer already active for STA %s type:%d", util::mac_to_string(sta_info->id).c_str(), sta_info->sta_timer_active);
            return 0;
        }
        memset(&start_steer_opp_timer_params, 0, sizeof(start_steer_opp_timer_params));
        start_steer_opp_timer_params.type = em_sta_timer_type_steer_opp;
        memcpy(start_steer_opp_timer_params.sta_mac, sta_info->id, sizeof(mac_address_t));
        memcpy(start_steer_opp_timer_params.source_bssid, source_bssid, sizeof(bssid_t));
        start_steer_opp_timer_params.duration_ms = steer_opp_win * 1000;

        em_printfout("Starting steer opportunity window: %u sec for STA %s", steer_opp_win, util::mac_to_string(sta_info->id).c_str());
        get_mgr()->io_process(em_bus_event_type_start_sta_timer, reinterpret_cast<unsigned char *>(&start_steer_opp_timer_params), sizeof(em_sta_timer_t));
        sta_info->sta_timer_active = static_cast<em_sta_timer_type_t>(sta_info->sta_timer_active | em_sta_timer_type_steer_opp);
    }

    if(is_profile2) {
        get_mgr()->io_process(em_bus_event_type_bss_tm_req_profile_2, reinterpret_cast<unsigned char *>(steer_req_p2),
            sizeof(em_profile2_steering_req_t));
    } else {
        get_mgr()->io_process(em_bus_event_type_bss_tm_req, reinterpret_cast<unsigned char *>(steer_req_p1), sizeof(em_steering_req_t));
    }

    return 0;
}

/* Local copy of tr181_alloc_string_prop(): this file is also built into the agent, without tr_181. */
static void btm_report_append_prop(bus_data_prop_t **list, const char *name, const char *value)
{
    bus_data_prop_t *prop = static_cast<bus_data_prop_t *>(calloc(1, sizeof(bus_data_prop_t)));
    if (prop == NULL) {
        return;
    }
    size_t name_len = strnlen(name, sizeof(prop->name) - 1U);
    memcpy(prop->name, name, name_len);
    prop->name[name_len] = '\0';
    prop->name_len = static_cast<uint32_t>(name_len);
    prop->is_data_set = true;
    prop->status = bus_error_success;

    size_t value_len = strlen(value) + 1U;
    prop->value.data_type = bus_data_type_string;
    prop->value.raw_data.bytes = malloc(value_len);
    if (prop->value.raw_data.bytes == NULL) {
        free(prop);
        return;
    }
    memcpy(prop->value.raw_data.bytes, value, value_len);
    prop->value.raw_data_len = static_cast<unsigned int>(value_len);

    if (*list == NULL) {
        *list = prop;
        return;
    }
    bus_data_prop_t *last = *list;
    while (last->next_data != NULL) {
        last = last->next_data;
    }
    last->next_data = prop;
}

int em_steering_t::handle_client_steering_report(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    em_steering_btm_rprt_t *btm_rprt;
    dm_easy_mesh_t *dm;
    em_device_info_t *dev_info;
    em_cmdu_t *cmdu;
    mac_address_t zero_mac = {0};

    const char* status_codes[] = {
        "Accept",
        "Reject_Unspecified",
        "Reject_Insufficient_Response",
        "Reject_Insufficient_Capacity",
        "Reject_Undesired",
        "Reject_Delay",
        "Reject_STA_List",
        "Reject_No_BSS",
        "Reject_Leaving_ESS"
    };

    dm = get_data_model();
    dev_info = dm->get_device_info();
    if (dev_info == NULL) {
        printf("%s:%d: Device info not found\n", __func__, __LINE__);
        return -1;
    }

    if (em_msg_t(em_msg_type_client_steering_btm_rprt, dev_info->profile, buff, len).validate(errors) == 0) {
        printf("%s:%d:Client Steering Request message validation failed\n",__func__,__LINE__);
        return -1;
    }

    cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));
    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    btm_rprt = reinterpret_cast<em_steering_btm_rprt_t *> (&tlv->value);

    mac_addr_str_t mac_str, bssid_str, target_str;
    dm_easy_mesh_t::macbytes_to_string(btm_rprt->sta_mac_addr, mac_str);
    dm_easy_mesh_t::macbytes_to_string(btm_rprt->bssid, bssid_str);
    dm_easy_mesh_t::macbytes_to_string(btm_rprt->target_bssid, target_str);

    if (btm_rprt->btm_status_code == BTM_STATUS_ACCEPT) {
        // STA accepted the BTM — steering succeeded on Controller side
        em_printfout("BTM accepted by sta=%s, steering succeeded", mac_str);
    } else {
        // STA rejected the BTM — log the rejection reason and retry
        em_printfout("BTM rejected by sta=%s (status=%d)", mac_str, btm_rprt->btm_status_code);
    }
    send_1905_ack_message(zero_mac, ntohs(cmdu->id), 0, dm->get_controller_interface_mac(), dm->get_agent_al_interface_mac());

    /* BSSID is the BSS the STA was on; the target is only known when the STA accepted. */
    wifi_bus_desc_t *desc = get_bus_descriptor();
    if (desc == nullptr) {
        em_printfout("Bus descriptor is null");
        return -1;
    }

    bus_data_prop_t *args = NULL;
    btm_report_append_prop(&args, "BSSID", bssid_str);
    btm_report_append_prop(&args, "STAMAC", mac_str);
    btm_report_append_prop(&args, "BTMStatusCode",
        btm_rprt->btm_status_code > 8 ? "Invalid" : status_codes[btm_rprt->btm_status_code]);
    if (btm_rprt->btm_status_code == BTM_STATUS_ACCEPT) {
        btm_report_append_prop(&args, "TargetBSSID", target_str);
    }

    raw_data_t raw;
    memset(&raw, 0, sizeof(raw));
    raw.data_type = bus_data_type_property;
    raw.raw_data.bytes = args;

    bus_handle_t *bus_hdl = get_mgr()->get_bus_hdl();
    if (bus_hdl != nullptr && desc->bus_event_publish_fn(bus_hdl, DEVICE_WIFI_DATAELEMENTS_CONTROLLER_BTMSTEER, &raw) == 0) {
        em_printfout("ControllerBTMSteer published: bssid=%s sta=%s status=%u target=%s",
            bssid_str, mac_str, btm_rprt->btm_status_code,
            btm_rprt->btm_status_code == BTM_STATUS_ACCEPT ? target_str : "-");
    } else {
        em_printfout("ControllerBTMSteer publish failed");
    }

    desc->bus_data_free_fn(&raw);
    free(args);
    return 0;
}

int em_steering_t::handle_ack_msg(unsigned char *buff, unsigned int len)
{
    std::vector<em_t *> em_radios;
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));
    unsigned short response_msg_id = ntohs(cmdu->id);
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
    bool rejected = ack_has_error_code(buff, len);
    get_mgr()->get_all_em_for_al_mac(hdr->src, em_radios);

    for (auto &em : em_radios)
    {
        //check for null em pointer in vector
        if (em == NULL) {
            em_printfout("Warning: Null em pointer in vector, skipping");
            continue;
        }

        if (em->get_state() == em_state_ctrl_acl_cfg_pending) {
            // The radio's own replay step moves it on once every chunk is acknowledged
            if (em->handle_acl_cfg_ack(response_msg_id, rejected)) {
                em_printfout("ACL replay ACK (msg_id:%u) handled for radio %s", response_msg_id,
                        util::mac_to_string(em->get_radio_interface_mac()).c_str());
            }
        } else if ((em->get_state() == em_state_ctrl_client_assoc_ctrl_req_pending) &&
            (response_msg_id == em->get_client_assoc_ctrl_req_msg_id())) {

            // Recorded before the state change that lets orch fini read it
            if (rejected) {
                em->note_cacr_refused(buff, len);
            }
            em->set_state(em_state_ctrl_configured);
            em->clear_client_assoc_ctrl_req_msg_id();
            em_printfout("CACR ACK handled for radio %s", util::mac_to_string(em->get_radio_interface_mac()).c_str());

        } else if (em->get_state() == em_state_ctrl_sta_steer_pending) {

            em->set_state(em_state_ctrl_steer_btm_req_ack_rcvd);
            em_printfout("Steering ACK handled for radio %s", util::mac_to_string(em->get_radio_interface_mac()).c_str());
       } else if(em->get_state() == em_state_agent_steer_btm_rpt_pending || em->get_state() == em_state_agent_steer_complete) {
            em->set_state(em_state_agent_configured);
            em_printfout("Set state to %d", em->get_state());
       }
    }
    em_radios.clear();
    return 0;
}

// True when bssid is one of this agent's AP BSSs that keeps a whitelist (backhaul). Same rule as
// the controller's ACL persistence: the stored mode, or the haul type while the mode is unknown.
static bool is_local_whitelist_bss(dm_easy_mesh_t *dm, const unsigned char *bssid)
{
    for (unsigned int i = 0; (dm != NULL) && (i < dm->get_num_bss()); i++) {
        em_bss_info_t *info = dm->get_bss_info(i);

        if ((info == NULL) || (info->vap_mode != em_vap_mode_ap) ||
                (memcmp(info->bssid.mac, bssid, sizeof(mac_address_t)) != 0)) {
            continue;
        }
        return (info->acl_filter_mode == EM_ACL_MODE_WHITELIST) ||
            ((info->acl_filter_mode == EM_ACL_MODE_UNKNOWN) && (info->id.haul_type == em_haul_type_backhaul));
    }
    return false;
}

int em_steering_t::handle_client_assoc_ctrl_req(unsigned char *buff, unsigned int len)
{
    em_printfout("Received Client Assoc Control Request from Controller");

    em_tlv_t *tlv;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    em_client_assoc_ctrl_req_t *assoc_ctrl_req;

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *> (buff);
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));
    unsigned short msg_id = ntohs(cmdu->id);
    dm_easy_mesh_t *dm = get_data_model();

    if (em_msg_t(em_msg_type_client_assoc_ctrl_req, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Client Association Control Request message validation failed");
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    assoc_ctrl_req = reinterpret_cast<em_client_assoc_ctrl_req_t *>(tlv->value);

    const uint16_t assoc_tlv_len = ntohs(tlv->len);
    const size_t fixed_len = sizeof(bssid_t) + sizeof(unsigned char) + sizeof(unsigned short) + sizeof(unsigned char);
    if (assoc_tlv_len < fixed_len) {
        em_printfout("invalid ClientAssocCtrlRequest TLV (tlv_len=%u expected_min=%zu)", assoc_tlv_len, fixed_len);
        return -1;
    }
    const uint8_t sta_count = assoc_ctrl_req->sta_count;
    const size_t expected_len = fixed_len + (static_cast<size_t>(sta_count) * sizeof(mac_address_t));
    if (sta_count == 0 || sta_count > MAX_STA_LIST || assoc_tlv_len < expected_len) {
        em_printfout("invalid ClientAssocCtrlRequest TLV (sta_count=%u tlv_len=%u expected_min=%zu max=%u)",
            sta_count, assoc_tlv_len, expected_len, MAX_STA_LIST);
        return -1;
    }

    // Collect indices of associated and unassociated STAs
    std::vector<uint8_t> associated_sta_indices;

    if ((assoc_ctrl_req->assoc_control == ASSOC_CONTROL_BLOCK) &&
            is_local_whitelist_bss(dm, assoc_ctrl_req->bssid)) {
        // Backhaul whitelist: BLOCK revokes the bSTA's allow entry and disconnects it if it is
        // associated (OneWifi removes the entry, then kicks), so an associated bSTA is the case it
        // exists for, not an error. Rejecting it would leave a revoked agent (e.g. one removed
        // from the network) allowed in the parent's live whitelist.
        send_1905_ack_message(assoc_ctrl_req->sta_list[0], msg_id, 0, hdr->dst, hdr->src);
    } else if (assoc_ctrl_req->assoc_control == ASSOC_CONTROL_BLOCK) {

        // Fronthaul: a Block does not apply to an associated STA (Error Code TLV, nothing applied)
        for (uint8_t i = 0; i < sta_count; i++) {
            mac_address_t sta_mac;
            memcpy(sta_mac, assoc_ctrl_req->sta_list[i], sizeof(mac_address_t));

            if (dm->is_sta_associated(assoc_ctrl_req->bssid, sta_mac)) {
                associated_sta_indices.push_back(i);
            }
        }

        if (!associated_sta_indices.empty()) {
            std::vector<const unsigned char*> list;
            for (auto idx : associated_sta_indices) {
                list.push_back(assoc_ctrl_req->sta_list[idx]);
            }
            em_printfout("sending ack with error code tlv");
            send_consolidated_1905_ack_message(list, msg_id, 1, hdr->src);

            // The Error Code TLVs name the STAs not blocked; the others in the request still are
            em_client_assoc_ctrl_req_t unassociated;
            memcpy(&unassociated, assoc_ctrl_req, fixed_len);
            unassociated.sta_count = 0;
            for (uint8_t i = 0; i < sta_count; i++) {
                if (std::find(associated_sta_indices.begin(), associated_sta_indices.end(), i) ==
                        associated_sta_indices.end()) {
                    memcpy(unassociated.sta_list[unassociated.sta_count++], assoc_ctrl_req->sta_list[i],
                        sizeof(mac_address_t));
                }
            }
            if (unassociated.sta_count != 0) {
                get_mgr()->io_process(em_bus_event_type_client_assoc_ctrl_req,
                    reinterpret_cast<unsigned char *> (&unassociated),
                    static_cast<unsigned int> (fixed_len + (unassociated.sta_count * sizeof(mac_address_t))));
            }
            return 0;
        } else {
             // No Error Code TLV needed when all requested STAs are unassociated.
             send_1905_ack_message(assoc_ctrl_req->sta_list[0], msg_id, 0, hdr->dst, hdr->src);
        }
    } else if (assoc_ctrl_req->assoc_control == ASSOC_CONTROL_UNBLOCK) {
        std::vector<const unsigned char*> list;
        for (uint8_t i = 0; i < sta_count; i++) {
            list.push_back(assoc_ctrl_req->sta_list[i]);
        }

        send_consolidated_1905_ack_message(list, msg_id, 0, hdr->src);
    } else {
        em_printfout("invalid assoc_control=%u (allowed: 0=Block, 1=Unblock)",
            assoc_ctrl_req->assoc_control);
        return -1;
    }
    // Send the association control request to OneWifi for HAL enforcement
    uint16_t tlv_len = ntohs(tlv->len);
    get_mgr()->io_process(em_bus_event_type_client_assoc_ctrl_req,
        reinterpret_cast<unsigned char *> (assoc_ctrl_req), tlv_len);

    return 0;
}

int em_steering_t::send_steering_complete_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short msg_type = em_msg_type_steering_complete;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();
    em_device_info_t *dev_info;

    dev_info = dm->get_device_info();
    if (dev_info == NULL) {
        printf("%s:%d: Device info not found\n", __func__, __LINE__);
        return -1;
    }

    // Dest: Controller AL MAC
    memcpy(tmp, dm->get_controller_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    // Src: Agent AL MAC
    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *>(&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *>(tmp);
    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // Steering Complete has no TLVs per §17.1.30 — just End of Message
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += sizeof(em_tlv_t);
    len += sizeof(em_tlv_t);

    if (em_msg_t(em_msg_type_steering_complete, dev_info->profile, buff,
            static_cast<unsigned int>(len)).validate(errors) == 0) {
        em_printfout("Steering Complete msg validation failed");
        return -1;
    }

    if (send_frame(buff, static_cast<unsigned int>(len)) < 0) {
        em_printfout("Steering Complete msg send failed, error:%d", errno);
        return -1;
    }

    em_printfout("Steering Complete message sent successfully");
    return static_cast<int>(len);
}

int em_steering_t::handle_steering_complete(unsigned char *buff, unsigned int len)
{
    em_cmdu_t *cmdu;
    mac_address_t zero_mac = {0};
    dm_easy_mesh_t *dm = get_data_model();

    if(dm == NULL) {
        printf("%s:%d: Data model not found\n", __func__, __LINE__);
        return -1;
    }

    cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    send_1905_ack_message(zero_mac, ntohs(cmdu->id), 0, dm->get_controller_interface_mac(), dm->get_agent_al_interface_mac());

    return 0;
}

void em_steering_t::queue_acl_list(const char *bss_key, const unsigned char *bssid,
            unsigned short validity_period, bool blocked)
{
    // A BSS holds at most EM_MAX_ACL_JSON_STAS entries: take them in one pass (a consistent
    // snapshot, no rescan per chunk), on the heap as this runs on the em thread
    std::unique_ptr<mac_address_t[]> macs(new mac_address_t[EM_MAX_ACL_JSON_STAS]);
    std::vector<unsigned short> remaining(EM_MAX_ACL_JSON_STAS);
    unsigned int num, i, start, end;
    unsigned char control = blocked ? ASSOC_CONTROL_BLOCK : ASSOC_CONTROL_UNBLOCK;

    // Expired timed blocks are not returned; a timed block is replayed with only its remaining
    // time, so a re-onboarding never restarts the full period.
    num = get_mgr()->get_bss_acl_macs(bss_key, blocked, 0, EM_MAX_ACL_JSON_STAS, macs.get(),
            remaining.data());

    // The Client Association Control TLV carries at most MAX_STA_LIST STAs and a single period,
    // so queue one request per run of at most MAX_STA_LIST STAs sharing the same period
    for (start = 0; start < num; start = i) {
        unsigned short period = blocked ? remaining[start] : validity_period;
        end = ((num - start) > MAX_STA_LIST) ? (start + MAX_STA_LIST) : num;
        i = start + 1;
        while ((i < end) && (!blocked || (remaining[i] == period))) {
            i++;
        }

        em_acl_cfg_chunk_t chunk;
        memset(&chunk, 0, sizeof(chunk));
        memcpy(chunk.bssid, bssid, sizeof(bssid_t));
        chunk.assoc_control = control;
        chunk.validity_period = period;
        if (blocked && (period != 0)) {
            struct timeval now;
            util::monotonic_now(&now);
            chunk.expiry = now.tv_sec + period;
        }
        chunk.sta_count = static_cast<unsigned char> (i - start);
        memcpy(chunk.sta_list, &macs[start], static_cast<size_t> (chunk.sta_count) * sizeof(mac_address_t));
        m_acl_cfg_chunks.push_back(chunk);
    }
}

int em_steering_t::queue_persisted_acl_cfg()
{
    dm_easy_mesh_t *dm = get_data_model();
    em_2xlong_string_t bss_key;

    if (dm == NULL) {
        em_printfout("Cannot send persisted ACL configuration: data model is unavailable");
        return -1;
    }

    for (unsigned int i = 0; i < dm->m_num_bss; i++) {
        em_bss_info_t *info = &dm->m_bss[i].m_bss_info;

        if ((memcmp(info->ruid.mac, get_radio_interface_mac(), sizeof(mac_address_t)) != 0) ||
                (info->vap_mode != em_vap_mode_ap)) {
            continue;
        }

        dm_bss_t::make_bss_key(info, bss_key, sizeof(bss_key));

        // Whitelist (backhaul): only the allowed list is meaningful, permanent (validity 0).
        // Blacklist (fronthaul): only the blocked list is meaningful, with its validity period.
        // A mode not known yet (row from an older build) follows the haul type, as CACR persistence does.
        bool whitelist = (info->acl_filter_mode == EM_ACL_MODE_WHITELIST) ||
                ((info->acl_filter_mode == EM_ACL_MODE_UNKNOWN) && (info->id.haul_type == em_haul_type_backhaul));
        if (whitelist) {
            // Until this allowed list reaches the agent, its whitelist BSS denies every child
            // STA (including after a VAP recreate), so log the start of that window.
            em_printfout("Sending persisted allowed list to whitelist BSS %s; children are denied until it is acknowledged",
                    bss_key);
            queue_acl_list(bss_key, info->bssid.mac, 0, false);
        } else {
            queue_acl_list(bss_key, info->bssid.mac, 0, true);
        }
    }

    return 0;
}

void em_steering_t::send_unacked_acl_cfg_chunks()
{
    struct timeval now;

    util::monotonic_now(&now);
    for (auto &chunk : m_acl_cfg_chunks) {
        if (chunk.acked) {
            continue;
        }
        // A timed block carries only the time left, so a resend never extends it. Once expired it
        // is dropped: validity 0 would make it permanent.
        if (chunk.expiry != 0) {
            if (chunk.expiry <= now.tv_sec) {
                em_printfout("Blocked ACL chunk for BSS %s (%u STAs) expired before it was acknowledged, dropped",
                        util::mac_to_string(chunk.bssid).c_str(), chunk.sta_count);
                chunk.acked = true;
                continue;
            }
            chunk.validity_period = static_cast<unsigned short> (chunk.expiry - now.tv_sec);
        }
        // A chunk that fails to go out stays unacknowledged and is sent again next round
        if (send_persisted_assoc_ctrl_req(chunk.bssid, chunk.assoc_control, chunk.validity_period,
                chunk.sta_count, chunk.sta_list) <= 0) {
            em_printfout("Failed sending %s ACL chunk for BSS %s (round %u)",
                    (chunk.assoc_control == ASSOC_CONTROL_BLOCK) ? "blocked" : "allowed",
                    util::mac_to_string(chunk.bssid).c_str(), m_acl_cfg_tx_cnt + 1);
            continue;
        }
        if (chunk.num_msg_ids < EM_MAX_ACL_CFG_TX_THRESH) {
            chunk.msg_ids[chunk.num_msg_ids++] = get_client_assoc_ctrl_req_msg_id();
        }
    }
}

void em_steering_t::process_acl_cfg()
{
    unsigned int unacked = 0;

    pthread_mutex_lock(&m_acl_cfg_lock);

    if (!m_acl_cfg_built) {
        if (queue_persisted_acl_cfg() == 0) {
            m_acl_cfg_built = true;
        } else if (++m_acl_cfg_tx_cnt >= EM_MAX_ACL_CFG_TX_THRESH) {
            em_printfout("Persisted ACL configuration failed for radio %s: ACL could not be read",
                    util::mac_to_string(get_radio_interface_mac()).c_str());
            m_acl_cfg_chunks.clear();
            m_acl_cfg_tx_cnt = 0;
            set_state(em_state_ctrl_acl_cfg_failed);
            pthread_mutex_unlock(&m_acl_cfg_lock);
            return;
        } else {
            pthread_mutex_unlock(&m_acl_cfg_lock);
            return;
        }
    }

    for (const auto &chunk : m_acl_cfg_chunks) {
        if (!chunk.acked) {
            unacked++;
        }
    }

    if (unacked == 0) {
        em_printfout("Persisted ACL configuration acknowledged for radio %s (%zu chunks)",
                util::mac_to_string(get_radio_interface_mac()).c_str(), m_acl_cfg_chunks.size());
        m_acl_cfg_chunks.clear();
        m_acl_cfg_tx_cnt = 0;
        m_acl_cfg_built = false;
        set_state(em_state_ctrl_acl_cfg_configured);
    } else if (m_acl_cfg_tx_cnt >= EM_MAX_ACL_CFG_TX_THRESH) {
        // Bounded: hand the radio back (orch fini moves acl_cfg_failed to configured). The next
        // onboarding of this agent replays the whole ACL again.
        for (const auto &chunk : m_acl_cfg_chunks) {
            if (!chunk.acked) {
                em_printfout("Persisted %s ACL chunk for BSS %s (%u STAs) not acknowledged after %u tries",
                        (chunk.assoc_control == ASSOC_CONTROL_BLOCK) ? "blocked" : "allowed",
                        util::mac_to_string(chunk.bssid).c_str(), chunk.sta_count, m_acl_cfg_tx_cnt);
            }
        }
        em_printfout("Persisted ACL configuration failed for radio %s: %u of %zu chunks unacknowledged",
                util::mac_to_string(get_radio_interface_mac()).c_str(), unacked, m_acl_cfg_chunks.size());
        m_acl_cfg_chunks.clear();
        m_acl_cfg_tx_cnt = 0;
        m_acl_cfg_built = false;
        set_state(em_state_ctrl_acl_cfg_failed);
    } else {
        send_unacked_acl_cfg_chunks();
        m_acl_cfg_tx_cnt++;
    }

    pthread_mutex_unlock(&m_acl_cfg_lock);
}

void em_steering_t::reset_acl_cfg()
{
    pthread_mutex_lock(&m_acl_cfg_lock);
    m_acl_cfg_chunks.clear();
    m_acl_cfg_tx_cnt = 0;
    m_acl_cfg_built = false;
    pthread_mutex_unlock(&m_acl_cfg_lock);
}

bool em_steering_t::handle_acl_cfg_ack(unsigned short msg_id, bool rejected)
{
    bool found = false;

    pthread_mutex_lock(&m_acl_cfg_lock);
    for (auto &chunk : m_acl_cfg_chunks) {
        for (unsigned int i = 0; (i < chunk.num_msg_ids) && !found; i++) {
            found = (chunk.msg_ids[i] == msg_id);
        }
        if (!found) {
            continue;
        }
        if (!chunk.acked && rejected) {
            // Only a fronthaul Block is refused, and only for a listed STA that is associated: the
            // agent blocks the others. Resending would be refused again, so it counts as answered;
            // the stored block stays, for the next replay.
            em_printfout("Agent did not block the associated STA(s) of persisted ACL chunk for BSS %s (msg_id:%u)",
                    util::mac_to_string(chunk.bssid).c_str(), msg_id);
        }
        chunk.acked = true;
        break;
    }
    pthread_mutex_unlock(&m_acl_cfg_lock);

    return found;
}

void em_steering_t::note_cacr_refused(unsigned char *buff, unsigned int len)
{
    const size_t hdr_len = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);
    // Error Code TLV value: reason code, then the STA MAC (create_error_code_tlv)
    const size_t err_len = sizeof(unsigned char) + sizeof(mac_address_t);
    unsigned char *tmp;
    size_t left;

    pthread_mutex_lock(&m_acl_cfg_lock);
    m_cacr_num_refused = 0;
    if (len > hdr_len) {
        tmp = buff + hdr_len;
        left = len - hdr_len;
        while (left >= sizeof(em_tlv_t)) {
            em_tlv_t *tlv = reinterpret_cast<em_tlv_t *> (tmp);
            size_t tlv_len = sizeof(em_tlv_t) + ntohs(tlv->len);

            if ((tlv->type == em_tlv_type_eom) || (tlv_len > left)) {
                break;
            }
            if ((tlv->type == em_tlv_type_error_code) && (ntohs(tlv->len) >= err_len) &&
                    (m_cacr_num_refused < MAX_STA_LIST)) {
                memcpy(m_cacr_refused[m_cacr_num_refused++], tlv->value + sizeof(unsigned char),
                    sizeof(mac_address_t));
            }
            tmp += tlv_len;
            left -= tlv_len;
        }
    }
    pthread_mutex_unlock(&m_acl_cfg_lock);
}

unsigned int em_steering_t::take_cacr_refused(mac_address_t *macs)
{
    unsigned int num;

    pthread_mutex_lock(&m_acl_cfg_lock);
    num = m_cacr_num_refused;
    if (macs != NULL) {
        memcpy(macs, m_cacr_refused, num * sizeof(mac_address_t));
    }
    m_cacr_num_refused = 0;
    pthread_mutex_unlock(&m_acl_cfg_lock);
    return num;
}

bool em_steering_t::ack_has_error_code(unsigned char *buff, unsigned int len)
{
    const size_t hdr_len = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);
    unsigned char *tmp;
    size_t left;

    if (len <= hdr_len) {
        return false;
    }
    tmp = buff + hdr_len;
    left = len - hdr_len;

    while (left >= sizeof(em_tlv_t)) {
        em_tlv_t *tlv = reinterpret_cast<em_tlv_t *> (tmp);
        size_t tlv_len = sizeof(em_tlv_t) + ntohs(tlv->len);

        if ((tlv->type == em_tlv_type_eom) || (tlv_len > left)) {
            break;
        }
        if (tlv->type == em_tlv_type_error_code) {
            return true;
        }
        tmp += tlv_len;
        left -= tlv_len;
    }

    return false;
}

void em_steering_t::process_ctrl_state()
{
    switch (get_state()) {
        case em_state_ctrl_sta_steer_pending:
            send_client_steering_req_msg();
            break;

        case em_state_ctrl_client_assoc_ctrl_req_pending:
            send_client_assoc_ctrl_req_msg();
            break;

        case em_state_ctrl_acl_cfg_pending:
            process_acl_cfg();
            break;

        default:
            break;
    }
}

void em_steering_t::process_agent_state()
{
    switch (get_state()) {
        case em_state_agent_steer_btm_rpt_pending:
            send_btm_report_msg();
            break;

        case em_state_agent_steer_complete:
            send_steering_complete_msg();
            break;

        default:
            break;
    }
}

void em_steering_t::process_msg(unsigned char *data, unsigned int len)
{
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (data + sizeof(em_raw_hdr_t));

    switch (htons(cmdu->type)) {
        case em_msg_type_client_steering_req:
            handle_client_steering_req(data, len);
            break;

        case em_msg_type_client_steering_btm_rprt:
            handle_client_steering_report(data, len);
            break;

        case em_msg_type_client_assoc_ctrl_req:
            handle_client_assoc_ctrl_req(data, len);
            break;

        case em_msg_type_1905_ack:
            handle_ack_msg(data, len);
            break;
            break;

        case em_msg_type_steering_complete:
            handle_steering_complete(data, len);
            break;

        default:
            break;
    }
}

em_steering_t::em_steering_t()
{
    m_client_steering_req_tx_cnt = 0;
    m_client_assoc_ctrl_req_tx_cnt = 0;
    m_acl_cfg_tx_cnt = 0;
    m_acl_cfg_built = false;
    m_cacr_num_refused = 0;
    pthread_mutex_init(&m_acl_cfg_lock, NULL);
}

em_steering_t::~em_steering_t()
{
    pthread_mutex_destroy(&m_acl_cfg_lock);
}
