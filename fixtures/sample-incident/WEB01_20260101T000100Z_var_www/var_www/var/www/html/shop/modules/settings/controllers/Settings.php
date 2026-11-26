<?php
defined('BASEPATH') OR exit('No direct script access allowed');

class Settings extends MX_Controller
{
    public function __construct()
    {
        parent::__construct();
    }

    public function index()
    {
        echo 'settings';
    }

    public function get_list()
    {
        echo json_encode([]);
    }
}
