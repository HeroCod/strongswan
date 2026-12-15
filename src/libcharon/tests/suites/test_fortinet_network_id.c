/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "test_suite.h"

#include <tests/utils/exchange_test_helper.h>
#include <tests/utils/sa_asserts.h>

static const int network_ids[] = { -1, 0, 128, 255 };

START_TEST(test_initiator_network_id)
{
	int expected = network_ids[_i];
	exchange_test_sa_conf_t conf = {
		.initiator = {
			.send_fortinet_network_id = expected >= 0,
			.fortinet_network_id = expected >= 0 ? expected : 0,
		},
		.responder = {
			.send_fortinet_network_id = TRUE,
			.fortinet_network_id = 42,
		},
	};
	ike_sa_t *init, *resp;
	ike_sa_id_t *init_id, *resp_id;
	child_cfg_t *child;
	mock_sender_t *sender = exchange_test_helper->sender;
	message_t *request, *decoded, *response;
	notify_payload_t *notify;
	chunk_t data;

	child = exchange_test_helper->create_sa(exchange_test_helper, &init,
											&resp, &conf);
	call_ikesa(init, initiate, child, NULL);
	request = sender->dequeue(sender);
	ck_assert(request);
	ck_assert_int_eq(IKE_SA_INIT, request->get_exchange_type(request));
	ck_assert(request->get_request(request));

	/* Decode a copy so the actual responder still receives the wire packet. */
	decoded = message_create_from_packet(request->get_packet(request));
	ck_assert_int_eq(SUCCESS, decoded->parse_header(decoded));
	ck_assert_int_eq(SUCCESS, decoded->parse_body(decoded, NULL));
	ck_assert_int_eq(61520, FORTINET_NETWORK_ID);
	notify = decoded->get_notify(decoded, FORTINET_NETWORK_ID);
	if (expected >= 0)
	{
		ck_assert(notify);
		ck_assert_int_eq(0, notify->get_protocol_id(notify));
		data = notify->get_notification_data(notify);
		ck_assert_int_eq(1, data.len);
		ck_assert_int_eq(expected, data.ptr[0]);
	}
	else
	{
		ck_assert(!notify);
	}
	decoded->destroy(decoded);

	init_id = init->get_id(init);
	resp_id = resp->get_id(resp);
	resp_id->set_initiator_spi(resp_id, init_id->get_initiator_spi(init_id));
	exchange_test_helper->process_message(exchange_test_helper, resp, request);
	response = sender->dequeue(sender);
	ck_assert(response);
	ck_assert_int_eq(IKE_SA_INIT, response->get_exchange_type(response));
	ck_assert(!response->get_request(response));
	decoded = message_create_from_packet(response->get_packet(response));
	ck_assert_int_eq(SUCCESS, decoded->parse_header(decoded));
	ck_assert_int_eq(SUCCESS, decoded->parse_body(decoded, NULL));
	ck_assert(!decoded->get_notify(decoded, FORTINET_NETWORK_ID));
	decoded->destroy(decoded);

	init_id->set_responder_spi(init_id, resp_id->get_responder_spi(resp_id));
	exchange_test_helper->process_message(exchange_test_helper, init, response);
	exchange_test_helper->process_message(exchange_test_helper, resp, NULL);
	exchange_test_helper->process_message(exchange_test_helper, init, NULL);
	assert_ike_sa_state(init, IKE_ESTABLISHED);
	assert_ike_sa_state(resp, IKE_ESTABLISHED);
	assert_child_sa_count(init, 1);
	assert_child_sa_count(resp, 1);

	call_ikesa(init, destroy);
	call_ikesa(resp, destroy);
}
END_TEST

Suite *fortinet_network_id_suite_create()
{
	Suite *s = suite_create("fortinet network ID");
	TCase *tc = tcase_create("IKE_SA_INIT");

	tcase_add_loop_test(tc, test_initiator_network_id, 0, countof(network_ids));
	suite_add_tcase(s, tc);
	return s;
}
