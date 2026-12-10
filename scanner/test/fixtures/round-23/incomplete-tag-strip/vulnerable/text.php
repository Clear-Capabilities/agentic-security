<?php
function strip($value) {
    return preg_replace('/<.*?>/', '', $value);
}
