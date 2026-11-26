<?php
defined('BASEPATH') OR exit('No direct script access allowed');
$route['default_controller'] = 'welcome';
$route['404_override'] = '';
$route['my/settings'] = 'settings/get_list';
$route['product/(:num)'] = 'orders/show/$1';
