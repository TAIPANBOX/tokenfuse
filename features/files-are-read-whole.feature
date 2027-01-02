Feature: A file is read whole or not at all

  A gateway that stops leaks reads the text of a Word file, a workbook and a presentation.
  One it cannot read whole is refused as a document that no scanner reads. Invariants 200
  and 203.

  # @test:a_clean_file_goes_on_and_says_it_was_read
  # @test:a_word_file_is_read_at_the_converse_door
  Scenario: A clean file comes
    Given a gateway that masks or blocks personal data
    When a Word file with nothing in it to find comes
    Then it goes on as it came, and the answer says that one file was read

  # @test:a_file_with_a_number_is_refused_for_the_number
  # @test:a_number_is_found_wherever_it_stands
  Scenario: A file holds a card number
    Given a gateway that masks or blocks personal data
    When the number stands in the body, a note, a comment or a property of a Word file
    Then the call is refused for the number, and the reason names where the file stands
    And nothing is masked, because nothing in a file can be

  # @test:a_number_over_several_runs_is_one
  Scenario: A number is written in pieces
    When a number is split over several runs of one paragraph
    Then it is found as one number

  # @test:two_neighbours_do_not_become_one
  Scenario: Two numbers stand side by side
    When two cells or two paragraphs each hold a short number
    Then they are not read as one long number

  # @test:a_deleted_number_and_its_replacement_are_both_found
  Scenario: A passage was changed with tracking on
    When a number stands in the text before the change, and another in the text after it
    Then both are found

  # @test:a_file_not_read_whole_is_refused_as_before_and_says_why
  # @test:a_part_of_an_unknown_kind_is_not_read
  Scenario: A file cannot be read whole
    Given a gateway that masks or blocks personal data
    When a Word file holds a macro, an embedded file, or a byte that belongs to nothing
    Then the call is refused, and the reason says what stood in the way and which setting lets it go on

  # @test:a_file_that_may_be_a_pdf_is_not_read
  Scenario: A file is two files at once
    Given a gateway that masks or blocks personal data
    When a Word file has the mark of a PDF in it, or is called one
    Then it is not read, because a reader of PDF would find another text in it

  # @test:a_picture_in_a_file_follows_the_switch
  Scenario: A file has a picture in it
    When a Word file holds a text and a picture
    Then it goes on with a note that the picture was not scanned, unless the operator refuses pictures
    And a file with a picture and no text is refused as one that nobody read

  # @test:with_files_off_no_file_is_read
  Scenario: The operator switches the reading off
    Given TOKENFUSE_DLP_FILES is "off"
    When a Word file comes
    Then it is treated as a document that no scanner reads

  # @test:a_workbook_and_a_presentation_are_read
  # @test:a_workbook_is_read
  # @test:a_presentation_is_read
  Scenario: A workbook or a presentation comes
    Given a gateway that masks or blocks personal data
    When a clean workbook or a clean presentation comes
    Then it goes on as it came, and the answer says that one file was read
    And one that holds a card number is refused for the number

  # @test:a_number_in_a_workbook_is_found_wherever_it_stands
  # @test:a_number_in_a_presentation_is_found_wherever_it_stands
  Scenario: A number stands outside the cells and the slides
    When it stands in a comment, a header, a chart, a hidden sheet, a speaker's note or a layout
    Then it is found

  # @test:a_number_with_an_exponent_is_written_out
  # @test:a_number_is_read_as_its_cell_shows_it
  Scenario: A workbook keeps a number in another way than it shows it
    When a cell keeps 4.111111111111111E15, or the format of a cell adds the first digits
    Then the number is found with the digits that a person sees

  # @test:two_cells_do_not_become_one_number
  Scenario: Two cells stand side by side
    When each of two cells of a row holds half of a long number
    Then they are not read as one number

  # @test:the_workbook_behind_a_chart_is_read
  # @test:a_file_in_a_file_that_is_not_read_whole_is_not_read
  Scenario: A chart has its workbook in the file
    When a document, a workbook or a presentation holds a chart with the workbook behind it
    Then that workbook is read by the same rules, and if it is not read whole the file is not

  # @test:a_presentation_of_pictures_has_no_words_of_its_own
  Scenario: Each slide is a picture
    When the only words of a presentation are those of its layouts and the numbers of its slides
    Then it is refused as a scan that nobody read
